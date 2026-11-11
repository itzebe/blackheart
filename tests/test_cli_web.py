"""CLI tests for the integrated `blackheart web` commands."""

from __future__ import annotations

import json

from blackheart.cli import main


def test_web_scope_in_scope(capsys):
    rc = main(["web", "scope", "https://api.target.com/x", "--allow", "*.target.com"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "IN SCOPE" in out


def test_web_scope_out_of_scope_exit_2(capsys):
    rc = main(["web", "scope", "https://evil.com", "--allow", "*.target.com"])
    assert rc == 2
    assert "OUT OF SCOPE" in capsys.readouterr().out


def test_web_scope_json(capsys):
    rc = main(["web", "scope", "https://api.target.com", "--allow", "*.target.com", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["in_scope"] is True
    assert data["matched_rule"] == "*.target.com"


def test_web_scope_vuln_class_excluded(capsys):
    rc = main(["web", "scope", "--vuln-class", "dos", "--allow", "*.target.com", "--exclude-class", "dos"])
    assert rc == 2
    assert "EXCLUDED" in capsys.readouterr().out


def test_web_classes(capsys):
    rc = main(["web", "classes", "--json"])
    assert rc == 0
    assert "sqli" in json.loads(capsys.readouterr().out)["classes"]


def test_web_verify_offline_trace_confirmed(tmp_path, capsys):
    finding = {
        "vuln_class": "sensitive-file",
        "url": "https://app.target.com/.env",
        "http_trace": [
            {"url": "https://app.target.com/.env", "status": 200, "headers": {},
             "body": "AWS_SECRET_ACCESS_KEY=abcd1234efgh"},
        ],
    }
    p = tmp_path / "finding.json"
    p.write_text(json.dumps(finding))
    rc = main(["web", "verify", "--finding", str(p), "--allow", "*.target.com", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "validated_finding"
    assert data["confirmed"] is True


def test_web_verify_requires_trace_or_live(tmp_path, capsys):
    finding = {"vuln_class": "sqli", "url": "https://app.target.com/q", "param": "id"}
    p = tmp_path / "finding.json"
    p.write_text(json.dumps(finding))
    rc = main(["web", "verify", "--finding", str(p)])
    assert rc == 2
    assert "http_trace" in capsys.readouterr().err


def test_web_verify_live_requires_scope(tmp_path, capsys):
    finding = {"vuln_class": "sqli", "url": "https://app.target.com/q", "param": "id"}
    p = tmp_path / "finding.json"
    p.write_text(json.dumps(finding))
    rc = main(["web", "verify", "--finding", str(p), "--live"])
    assert rc == 2
    assert "scope allow-list" in capsys.readouterr().err


def test_web_verify_out_of_scope_blocks(tmp_path, capsys):
    finding = {
        "vuln_class": "sensitive-file",
        "url": "https://evil.com/.env",
        "http_trace": [{"url": "https://evil.com/.env", "status": 200, "headers": {},
                        "body": "AWS_SECRET_ACCESS_KEY=abcd1234efgh"}],
    }
    p = tmp_path / "finding.json"
    p.write_text(json.dumps(finding))
    # In-scope allow list excludes evil.com: the scope-bound fetcher blocks the
    # request, so the oracle sees no body and cannot confirm.
    rc = main(["web", "verify", "--finding", str(p), "--allow", "*.target.com", "--json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["confirmed"] is False
