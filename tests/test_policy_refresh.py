"""A policy refresh diffs the modelled fields and re-runs the gate, without rewriting history."""

from __future__ import annotations

import hashlib
import json

from blackheart.bounty.gate import CandidateRecord
from blackheart.program_intel.refresh import refresh_policy

OLD = """# Example Program

## Assets in Scope
- https://app.example.com (main application)
- 0x1234567890abcdef1234567890abcdef12345678 (vault contract)

## Out of Scope
- Self-XSS
- Known issues

## Severity
Critical: $10000
High: $5000
Medium: $1000
Low: $200

Only Critical and High are accepted.

## Testing rules
- No denial of service testing
- Rate limit: 5 requests per second
"""

NEW = OLD.replace(
    "- https://app.example.com (main application)",
    "- https://app.example.com (main application)\n"
    "- https://new.example.com (new application)",
).replace("High: $5000", "High: $6000")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record() -> CandidateRecord:
    return CandidateRecord(
        candidate_id="C-1",
        target="https://app.example.com",
        component="https://app.example.com",
        program="Example",
        policy_url="https://example.test/old",
        policy_verified_at="2026-01-01",
        policy_text=OLD,
        policy_sha256=_sha(OLD),
        in_scope_assets=["https://app.example.com"],
        vulnerability_class="authorization",
        required_impact="cross-tenant read",
    )


def test_a_new_asset_and_payout_are_reported_as_changes():
    result = refresh_policy(
        OLD, NEW, program="Example", old_url="https://example.test/old",
        new_url="https://example.test/new")
    assert result.changed is True
    assert result.old_sha256 != result.new_sha256
    kinds = {change["kind"] for change in result.changes}
    assert "asset-added" in kinds
    added = [c for c in result.changes if c["kind"] == "asset-added"]
    assert any("new.example.com" in c["detail"] for c in added)
    assert result.reassessment is None
    assert result.record is None


def test_identical_policy_is_reported_unchanged():
    result = refresh_policy(OLD, OLD, program="Example")
    assert result.changed is False
    assert result.changes == []
    assert "identical" in result.notes[0]


def test_a_candidate_is_re_evaluated_against_the_new_policy():
    result = refresh_policy(OLD, NEW, program="Example", record=_record())
    assert result.record is not None
    assert result.record["policy_sha256"] == _sha(NEW)
    assert any("new.example.com" in asset for asset in result.record["in_scope_assets"])
    assert result.reassessment is not None
    assert result.reassessment["policy_verified"] is True
    assert result.reassessment["candidate_id"] == "C-1"
    # The refresh never claims the candidate is submission-ready on its own.
    assert result.reassessment["submission_ready"] is False
    assert any("required_impact" in note for note in result.notes)


def test_cli_writes_the_report_and_never_touches_the_old_record(tmp_path, capsys):
    from blackheart.cli import main

    old = tmp_path / "old.txt"
    new = tmp_path / "new.txt"
    record = tmp_path / "candidate.json"
    out = tmp_path / "refresh.json"
    updated = tmp_path / "candidate.updated.json"
    old.write_text(OLD, encoding="utf-8")
    new.write_text(NEW, encoding="utf-8")
    record.write_text(json.dumps(_record().to_dict()), encoding="utf-8")
    before = record.read_text(encoding="utf-8")

    code = main([
        "program", "refresh", "--old", str(old), "--new", str(new),
        "--program", "Example", "--old-url", "https://example.test/old",
        "--new-url", "https://example.test/new", "--record", str(record),
        "--out", str(out), "--write-record", str(updated),
    ])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["changed"] is True
    assert payload["reassessment"]["policy_verified"] is True
    assert out.exists() and updated.exists()
    assert json.loads(updated.read_text())["policy_sha256"] == _sha(NEW)
    assert record.read_text(encoding="utf-8") == before
