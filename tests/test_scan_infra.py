"""Infrastructure is part of the model: each rule fires on its twin and not on the guard."""

from pathlib import Path

import pytest

from blackheart.objectives import _OBJECTIVE_CATALOG
from blackheart.scan import scan_tree
from blackheart.scan.infra import (
    COMPOSE,
    DOCKERFILE,
    GITHUB_ACTIONS,
    INFRA_LANGUAGES,
    INFRA_RULES,
    KUBERNETES,
    NGINX,
    SYSTEMD,
    TERRAFORM,
    infra_language,
)

VULNERABLE = {
    DOCKERFILE: ("Dockerfile", "FROM alpine:3.20\nRUN curl -sSL https://example.com/install.sh | sh\n"),
    COMPOSE: ("docker-compose.yml",
              "services:\n  app:\n    image: x\n    privileged: true\n"
              "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"),
    KUBERNETES: ("k8s/deployment.yaml",
                 "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                 "      containers:\n      - name: a\n        securityContext:\n"
                 "          privileged: true\n          runAsUser: 0\n"
                 "          allowPrivilegeEscalation: true\n        volumeMounts:\n"
                 "        - name: host\n          mountPath: /host\n"
                 "      volumes:\n      - name: host\n        hostPath:\n"
                 "          path: /\n"),
    TERRAFORM: ("infra/main.tf",
                'resource "aws_security_group" "s" {\n'
                '  ingress {\n    from_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
                'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'),
    NGINX: ("nginx.conf", "server {\n  location / {\n    proxy_pass http://backend;\n  }\n}\n"),
    GITHUB_ACTIONS: (".github/workflows/ci.yml",
                     "on:\n  pull_request_target:\n    types: [opened]\n"
                     "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n"),
    SYSTEMD: ("deploy/app.service",
              "[Service]\nExecStart=/bin/sh -c '/usr/local/bin/app --flag'\n"),
}

GUARDED = {
    DOCKERFILE: ("Dockerfile",
                 "FROM alpine:3.20\nRUN curl -sSL -o /tmp/i.sh https://example.com/install.sh \\\n"
                 " && echo 'd5f2  /tmp/i.sh' | sha256sum -c - && sh /tmp/i.sh\n"),
    COMPOSE: ("docker-compose.yml",
              "services:\n  app:\n    image: x\n    read_only: true\n"
              "    security_opt:\n      - no-new-privileges:true\n"),
    KUBERNETES: ("k8s/deployment.yaml",
                 "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                 "      securityContext:\n        runAsNonRoot: true\n        runAsUser: 65532\n"
                 "      containers:\n      - name: a\n        securityContext:\n"
                 "          privileged: false\n          allowPrivilegeEscalation: false\n"
                 "          readOnlyRootFilesystem: true\n"),
    TERRAFORM: ("infra/main.tf",
                'resource "aws_security_group" "s" {\n'
                '  ingress {\n    from_port = 22\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n'
                'resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n'),
    NGINX: ("nginx.conf", "server {\n  location / {\n    proxy_pass https://backend;\n  }\n}\n"),
    GITHUB_ACTIONS: (".github/workflows/ci.yml",
                     "on:\n  pull_request:\n    types: [opened]\n"
                     "jobs:\n  t:\n    steps:\n"
                     "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"),
    SYSTEMD: ("deploy/app.service",
              "[Service]\nExecStart=/usr/local/bin/app --flag\n"),
}


PATHS = {
    DOCKERFILE: "Dockerfile",
    COMPOSE: "docker-compose.yml",
    KUBERNETES: "k8s/deployment.yaml",
    TERRAFORM: "infra/main.tf",
    NGINX: "nginx.conf",
    GITHUB_ACTIONS: ".github/workflows/ci.yml",
    SYSTEMD: "deploy/app.service",
}


def _tree(tmp_path: Path, entries: dict) -> Path:
    for kind, (_, text) in entries.items():
        path = tmp_path / PATHS[kind]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_every_infra_kind_has_rules_and_a_catalogued_category():
    assert set(INFRA_RULES) == set(INFRA_LANGUAGES)
    for kind, rules in INFRA_RULES.items():
        assert rules, kind
        for rule in rules:
            assert rule.category in _OBJECTIVE_CATALOG, rule.name


@pytest.mark.parametrize("kind", sorted(INFRA_LANGUAGES))
def test_the_vulnerable_twin_fires_and_the_guarded_twin_is_clean(tmp_path, kind):
    vulnerable = scan_tree(_tree(tmp_path / "v", {kind: VULNERABLE[kind]}))
    guarded = scan_tree(_tree(tmp_path / "g", {kind: GUARDED[kind]}))
    rules = {rule.name for rule in INFRA_RULES[kind]}
    fired = {flag.rule for flag in vulnerable.flags}
    assert fired & rules, f"{kind}: no rule fired on the vulnerable twin ({fired})"
    assert not ({flag.rule for flag in guarded.flags} & rules), (
        f"{kind}: the guarded twin fired {guarded.flags}")


def test_a_commented_example_is_not_a_lead(tmp_path):
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\n# securityContext:\n#   privileged: true\n",
        encoding="utf-8")
    report = scan_tree(tmp_path)
    assert not [flag for flag in report.flags if flag.rule.startswith("k8s-")]


def test_infrastructure_is_opened_by_the_same_coverage_ledger(tmp_path):
    _tree(tmp_path, {KUBERNETES: VULNERABLE[KUBERNETES],
                     TERRAFORM: VULNERABLE[TERRAFORM],
                     GITHUB_ACTIONS: VULNERABLE[GITHUB_ACTIONS]})
    report = scan_tree(tmp_path)
    opened = {c.language for c in report.coverage if c.status == "SCANNED"}
    assert {KUBERNETES, TERRAFORM, GITHUB_ACTIONS} <= opened
    assert report.verdict == "SCANNED"


@pytest.mark.parametrize("path,expected", [
    ("Dockerfile", DOCKERFILE),
    ("docker-compose.yml", COMPOSE),
    ("deploy/app.service", SYSTEMD),
    ("nginx.conf", NGINX),
    ("infra/main.tf", TERRAFORM),
    (".github/workflows/ci.yml", GITHUB_ACTIONS),
    ("k8s/deployment.yaml", KUBERNETES),
    ("src/app.py", None),
])
def test_the_kind_is_recognised_from_the_path(path, expected, tmp_path):
    target = tmp_path / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")
    assert infra_language(target) == expected
