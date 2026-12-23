"""One bounded web scan: crawl, then hand the discovered surface to the tools.

The adapters are replaced with fakes here, because the point is the orchestration
(which tool runs on which URL, what is skipped and why), not the binaries. The
adapter parsers have their own tests.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from blackheart.models import AuthorizationRecord
from blackheart.tools.adapters.base import ToolFinding, ToolRun
from blackheart.web import scan as scan_mod
from blackheart.web.crawl import CrawlResult


_VERIFIED_NOW = datetime.now(timezone.utc).isoformat()


def _record(base):
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=base,
        scope_url=base + "/", checked_at=_VERIFIED_NOW,
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets={base: "AUTHORIZED"}, asset_classes={base: "AUTHORIZED"})


def _crawl(base):
    return CrawlResult(
        base=base, pages=[base + "/a", base + "/b"],
        params={base + "/a": ["q"]}, js_endpoints=[base + "/api"])


def _run(tool, target, finding=False):
    run = ToolRun(tool=tool, target=target, asset=target, command=f"{tool} {target}",
                  available=True, authorized=True, returncode=0)
    if finding:
        run.findings.append(ToolFinding(
            tool=tool, kind="match", target=target, severity="high",
            detail="a match", evidence="line"))
    return run


@pytest.fixture
def patched(monkeypatch):
    calls: list[tuple[str, str]] = []

    def fake(tool):
        def run(target, **kwargs):
            calls.append((tool, target))
            return _run(tool, target, finding=tool == "nuclei")
        return run

    monkeypatch.setattr(scan_mod, "crawl", lambda base, **kw: _crawl(base))
    for tool in ("httpx", "nuclei", "dalfox", "katana", "wafw00f", "arjun",
                 "ffuf", "gobuster", "sqlmap"):
        monkeypatch.setattr(scan_mod, f"run_{tool}", fake(tool))
    return calls


def test_the_scan_drives_the_named_tools_and_reports_the_leads(patched):
    result = scan_mod.web_scan(
        _record("https://app.example"), "https://app.example",
        tools=("httpx", "nuclei", "dalfox"))
    assert [tool for tool, _ in patched] == [
        "httpx", "httpx", "httpx", "httpx", "nuclei", "dalfox"]
    assert result.findings()[0]["tool"] == "nuclei"
    assert result.to_dict()["findings"][0]["severity"] == "high"


def test_a_wordlist_tool_without_a_wordlist_is_skipped_with_its_reason(patched):
    result = scan_mod.web_scan(
        _record("https://app.example"), "https://app.example", tools=("ffuf",))
    assert patched == []
    assert result.skipped == [{"tool": "ffuf", "reason": "requires --wordlist"}]


def test_a_parameter_tool_with_no_parameter_is_skipped(monkeypatch, patched):
    monkeypatch.setattr(scan_mod, "crawl", lambda base, **kw: CrawlResult(base=base))
    result = scan_mod.web_scan(
        _record("https://app.example"), "https://app.example", tools=("dalfox",))
    assert result.skipped[0]["tool"] == "dalfox"


def test_an_unknown_tool_is_refused_before_anything_runs(patched):
    with pytest.raises(ValueError):
        scan_mod.web_scan(
            _record("https://app.example"), "https://app.example", tools=("nuclei", "nmapx"))
    assert patched == []
