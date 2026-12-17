"""Acceptance tests for early target discovery.

Every test is offline: a fake ``fetch_text`` returns realistic payloads shaped
like the live sources (DeFiLlama ``/protocols`` and GitHub repository search),
so the real parsers, dedupe ledger and report are exercised without a network.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from blackheart.watch.discover import (
    AUTHORIZATIONS,
    DEFAULT_SOURCES,
    Candidate,
    CandidateLedger,
    DiscoveryConfig,
    DiscoveryError,
    SourceSpec,
    canonical_repo,
    parse_defillama,
    parse_feed,
    parse_github,
    parse_rss,
    render_discovery,
    run_discovery,
    score_candidate,
    write_discovery,
)
from blackheart.watch.registry import load_registry

REPO_ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
NOW_ISO = NOW.isoformat()


def _days_ago(days: float) -> str:
    return datetime.fromtimestamp(
        NOW.timestamp() - days * 86400, tz=timezone.utc
    ).isoformat()


def _candidate(**overrides) -> Candidate:
    base = dict(
        source="feed",
        source_id="acme-vault",
        name="Acme Vault",
        kind="bug_bounty",
        url="https://example.test/acme",
        venue="feed",
        created_at=_days_ago(2),
        authorization="policy_required",
    )
    base.update(overrides)
    return Candidate(**base)


def _run(sources, fetch, tmp_path: Path, *, registry=(), dry_run=False):
    config = DiscoveryConfig(
        sources=tuple(sources),
        ledger_path=str(tmp_path / "ledger.jsonl"),
        out_dir=str(tmp_path / "out"),
        now=NOW_ISO,
        live=False,
        dry_run=dry_run,
    )
    return run_discovery(config, fetch_text=fetch, registry=registry)


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #

def test_defillama_keeps_fresh_and_rejects_old_child_cex_and_dust():
    records = [
        {
            "id": "1", "name": "FreshVault", "slug": "freshvault",
            "listedAt": int(NOW.timestamp() - 2 * 86400), "tvl": 12_000_000,
            "category": "Lending", "chains": ["Ethereum"], "url": "https://fresh.test",
        },
        {
            "id": "2", "name": "OldProtocol", "slug": "old",
            "listedAt": int(NOW.timestamp() - 341 * 86400), "tvl": 5e8,
            "category": "Lending", "chains": ["Ethereum"],
        },
        {
            "id": "3", "name": "Child", "slug": "child",
            "listedAt": int(NOW.timestamp() - 2 * 86400), "tvl": 5e7,
            "category": "Lending", "chains": ["Ethereum"], "parentProtocol": "parent",
        },
        {
            "id": "4", "name": "CentralExchange", "slug": "cex",
            "listedAt": int(NOW.timestamp() - 2 * 86400), "tvl": 5e8,
            "category": "CEX", "chains": ["Ethereum"],
        },
        {
            "id": "5", "name": "Dust", "slug": "dust",
            "listedAt": int(NOW.timestamp() - 2 * 86400), "tvl": 10,
            "category": "Lending", "chains": ["Ethereum"],
        },
        {"id": "6", "listedAt": int(NOW.timestamp()), "tvl": 1e7},
    ]
    candidates, rejected = parse_defillama(
        records, now=NOW, max_age_days=45, min_tvl_usd=100_000
    )
    assert [c.name for c in candidates] == ["FreshVault"]
    fresh = candidates[0]
    assert fresh.kind == "protocol"
    assert fresh.authorization == "policy_required"
    assert fresh.tvl_usd == 12_000_000
    reasons = " | ".join(r["reason"] for r in rejected)
    assert "child of an existing protocol" in reasons
    assert "centralised exchange" in reasons
    assert "below" in reasons
    assert "no name" in reasons


def test_github_keeps_supported_language_and_rejects_old_fork_archived_and_unscannable():
    payload = {"items": [
        {
            "full_name": "acme/fresh", "html_url": "https://github.com/acme/fresh",
            "created_at": _days_ago(3), "language": "Solidity",
            "fork": False, "archived": False, "stargazers_count": 4,
        },
        {
            "full_name": "acme/rust", "html_url": "https://github.com/acme/rust",
            "created_at": _days_ago(4), "language": "Rust",
            "owner": {"login": "acme", "type": "Organization"},
        },
        {
            "full_name": "acme/ts", "html_url": "https://github.com/acme/ts",
            "created_at": _days_ago(4), "language": "TypeScript",
            "owner": {"login": "acme", "type": "Organization"},
        },
        {
            "full_name": "acme/old", "html_url": "https://github.com/acme/old",
            "created_at": _days_ago(400), "language": "Solidity",
        },
        {
            "full_name": "acme/fork", "html_url": "https://github.com/acme/fork",
            "created_at": _days_ago(2), "language": "Solidity", "fork": True,
        },
        {
            "full_name": "acme/archived", "html_url": "https://github.com/acme/archived",
            "created_at": _days_ago(2), "language": "Solidity", "archived": True,
        },
        {
            "full_name": "acme/html", "html_url": "https://github.com/acme/html",
            "created_at": _days_ago(2), "language": "HTML",
        },
    ]}
    candidates, rejected = parse_github(payload, now=NOW, max_age_days=30)
    assert [c.name for c in candidates] == ["acme/fresh", "acme/rust", "acme/ts"]
    langs = {c.name: c.languages for c in candidates}
    assert langs["acme/rust"] == ("Rust/Substrate",)
    assert langs["acme/ts"] == ("JavaScript/TypeScript",)
    assert all(c.authorization == "operator_only" for c in candidates)
    reasons = " | ".join(r["reason"] for r in rejected)
    assert "fork or archived" in reasons
    assert "no scan pack" in reasons
    assert "created 400d ago" in reasons


def test_github_rejects_a_personal_dump_and_keeps_a_real_project():
    """A fresh copy of someone else's code is not a newer program.

    GitHub's ``fork`` flag does not mark a repository that was pushed rather than
    forked, so the owner type and the community signal decide instead.
    """
    payload = {"items": [
        {   # personal, no stars, no forks -- the StakeWise-V3-Core shape
            "full_name": "someone/StakeWise-V3-Core", "language": "Solidity",
            "created_at": _days_ago(0), "fork": False, "archived": False,
            "stargazers_count": 0, "forks_count": 0,
            "owner": {"login": "someone", "type": "User"},
        },
        {   # personal, below the default star bar, no forks
            "full_name": "someone/two-stars", "language": "Solidity",
            "created_at": _days_ago(1), "stargazers_count": 2, "forks_count": 0,
            "owner": {"login": "someone", "type": "User"},
        },
        {   # personal but somebody already forked it: a real project
            "full_name": "someone/forked", "language": "Solidity",
            "created_at": _days_ago(1), "stargazers_count": 0, "forks_count": 1,
            "owner": {"login": "someone", "type": "User"},
        },
        {   # organisation with no stars yet: a real project
            "full_name": "acme/brand-new", "language": "Solidity",
            "created_at": _days_ago(2), "stargazers_count": 0, "forks_count": 0,
            "owner": {"login": "acme", "type": "Organization"},
        },
    ]}
    candidates, rejected = parse_github(payload, now=NOW, max_age_days=30)
    kept = sorted(c.name for c in candidates)
    assert kept == ["acme/brand-new", "someone/forked"]
    reasons = " | ".join(r["reason"] for r in rejected)
    assert "personal repository with no community signal" in reasons
    assert "0 stars, 0 forks" in reasons
    assert "2 stars, 0 forks" in reasons
    signals = {c.name: c.raw for c in candidates}
    assert signals["someone/forked"]["forks"] == 1
    assert signals["acme/brand-new"]["owner_type"] == "Organization"


def test_github_star_filter_can_be_disabled():
    """``min_stars=0`` restores the old behaviour for an operator who wants it."""
    payload = {"items": [
        {
            "full_name": "someone/dump", "language": "Solidity",
            "created_at": _days_ago(0), "stargazers_count": 0, "forks_count": 0,
            "owner": {"login": "someone", "type": "User"},
        },
    ]}
    candidates, rejected = parse_github(payload, now=NOW, max_age_days=30, min_stars=0)
    assert [c.name for c in candidates] == ["someone/dump"]
    assert rejected == []


def test_feed_maps_custom_fields_and_rejects_missing_name():
    payload = {"contests": [
        {
            "title": "Acme Vault contest", "slug": "acme-vault",
            "starts": _days_ago(1), "ends": "2026-12-12T00:00:00Z",
            "repo": "https://github.com/acme/vault", "prize": 50_000,
        },
        {"slug": "no-title", "starts": _days_ago(1)},
    ]}
    mapping = {
        "name": "title",
        "source_id": "slug",
        "created_at": "starts",
        "deadline": "ends",
        "repo_url": "repo",
    }
    candidates, rejected = parse_feed(
        payload, source="code4rena", kind="audit_contest", venue="code4rena",
        authorization="contest_rules", mapping=mapping, now=NOW,
    )
    assert len(candidates) == 1
    c = candidates[0]
    assert c.name == "Acme Vault contest"
    assert c.kind == "audit_contest"
    assert c.authorization == "contest_rules"
    assert c.repo_url == "https://github.com/acme/vault"
    assert c.deadline.startswith("2026-12-12")
    assert rejected and rejected[0]["reason"] == "no name"


def test_rss_parses_items_and_refuses_a_dtd():
    xml = """<?xml version="1.0"?>
    <rss><channel>
      <item>
        <title>New contest: Acme</title>
        <link>https://contest.test/1</link>
        <pubDate>Mon, 07 Dec 2026 10:00:00 GMT</pubDate>
      </item>
      <item><description>no title here</description></item>
    </channel></rss>"""
    candidates, rejected = parse_rss(
        xml, source="contest", kind="audit_contest", venue="contest",
        authorization="contest_rules", now=NOW,
    )
    assert [c.name for c in candidates] == ["New contest: Acme"]
    assert candidates[0].created_at.startswith("2026-12-07")
    assert rejected and rejected[0]["reason"] == "item has no title"

    with pytest.raises(DiscoveryError):
        parse_rss(
            '<!DOCTYPE rss [<!ENTITY x "y">]><rss/>',
            source="contest", kind="audit_contest", venue="contest",
            authorization="contest_rules", now=NOW,
        )


# --------------------------------------------------------------------------- #
# Candidate invariants
# --------------------------------------------------------------------------- #

def test_candidate_is_a_lead_never_a_finding_or_authorization():
    candidate = _candidate()
    data = candidate.to_dict()
    assert data["verdict"] == "CANDIDATE"
    assert data["authorization"] in AUTHORIZATIONS
    assert "submission_permitted" not in data
    assert candidate.identity_keys


def test_candidate_rejects_unknown_kind_and_authorization():
    with pytest.raises(DiscoveryError):
        _candidate(kind="not-a-kind")
    with pytest.raises(DiscoveryError):
        _candidate(authorization="granted")


def test_canonical_repo_normalises_github_forms():
    for value in (
        "https://github.com/Owner/Name",
        "http://www.github.com/Owner/Name/",
        "git@github.com:Owner/Name.git",
        "Owner/Name",
    ):
        assert canonical_repo(value) == "owner/name"


# --------------------------------------------------------------------------- #
# Run, ledger and registry
# --------------------------------------------------------------------------- #

def test_second_run_marks_seen_and_ledger_verifies(tmp_path):
    fetch = lambda url: json.dumps([{"name": "Acme", "url": "https://acme.test"}])
    spec = SourceSpec("feed", "feed.json", kind="bug_bounty", venue="feed",
                      authorization="policy_required")

    first = _run([spec], fetch, tmp_path)
    assert [r.status for r in first.records] == ["NEW"]
    assert first.exit_code == 0

    second = _run([spec], fetch, tmp_path)
    assert [r.status for r in second.records] == ["SEEN"]
    assert second.counts()["new"] == 0

    ledger = CandidateLedger(tmp_path / "ledger.jsonl")
    assert ledger.verify()["ok"] is True


def test_registered_target_is_detected_from_the_real_watchlist(tmp_path):
    registry = load_registry()
    fetch = lambda url: json.dumps([{
        "name": "Lido core",
        "repo_url": "https://github.com/lidofinance/core",
        "url": "https://github.com/lidofinance/core",
    }])
    spec = SourceSpec("feed", "feed.json", kind="repository", venue="github",
                      authorization="operator_only")
    report = _run([spec], fetch, tmp_path, registry=registry)
    assert [r.status for r in report.records] == ["REGISTERED"]


def test_cross_source_duplicate_keeps_the_more_specific_kind(tmp_path):
    repo = "https://github.com/acme/vault"
    payloads = {
        "github.json": json.dumps([{
            "name": "acme/vault", "repo_url": repo, "url": repo,
        }]),
        "contest.json": json.dumps([{
            "name": "Acme Vault", "repo_url": repo, "url": "https://contest.test/1",
        }]),
    }
    specs = [
        SourceSpec("feed", "github.json", kind="repository", venue="github",
                   authorization="operator_only"),
        SourceSpec("feed", "contest.json", kind="audit_contest", venue="contest",
                   authorization="contest_rules"),
    ]
    report = _run(specs, lambda url: payloads[url], tmp_path)
    assert len(report.records) == 1
    assert report.records[0].candidate.kind == "audit_contest"


def test_source_failure_is_a_gap_not_nothing_new(tmp_path):
    def boom(url):
        raise DiscoveryError("upstream 503")

    spec = SourceSpec("feed", "feed.json", kind="bug_bounty", venue="feed",
                      authorization="policy_required")
    report = _run([spec], boom, tmp_path)
    assert report.exit_code == 2
    assert report.gaps and report.gaps[0]["reason"] == "upstream 503"
    assert report.counts()["new"] == 0
    assert "Gaps" in render_discovery(report)


def test_no_matching_source_is_a_gap_not_a_clean_sweep(tmp_path):
    config = DiscoveryConfig(
        sources=(SourceSpec("defillama", "https://api.llama.fi/protocols"),),
        ledger_path=str(tmp_path / "ledger.jsonl"),
        out_dir=str(tmp_path / "out"),
        only_sources=("feed",),
        now=NOW_ISO,
        live=False,
    )
    report = run_discovery(config, registry=())
    assert report.exit_code == 2
    assert report.gaps and report.gaps[0]["source"] == "(none)"


def test_network_disabled_without_a_fetcher_is_a_gap(tmp_path):
    config = DiscoveryConfig(
        sources=(SourceSpec("feed", "feed.json"),),
        ledger_path=str(tmp_path / "ledger.jsonl"),
        out_dir=str(tmp_path / "out"),
        now=NOW_ISO,
        live=False,
    )
    report = run_discovery(config, registry=())
    assert report.exit_code == 2
    assert report.gaps


def test_dry_run_does_not_write_the_ledger(tmp_path):
    fetch = lambda url: json.dumps([{"name": "Acme", "url": "https://acme.test"}])
    spec = SourceSpec("feed", "feed.json", kind="bug_bounty", venue="feed",
                      authorization="policy_required")
    report = _run([spec], fetch, tmp_path, dry_run=True)
    assert report.new
    assert not (tmp_path / "ledger.jsonl").exists()


# --------------------------------------------------------------------------- #
# Ranking and rendering
# --------------------------------------------------------------------------- #

def test_ranking_is_explainable_and_capped():
    strong = _candidate(
        kind="audit_contest",
        created_at=_days_ago(1),
        deadline=_days_ago(-3),
        tvl_usd=200_000_000,
        languages=("Solidity",),
        authorization="contest_rules",
    )
    score, reasons = score_candidate(strong, now=NOW)
    assert 0 < score <= 100
    joined = " | ".join(reasons)
    assert "fresh" in joined
    assert "deadline" in joined
    assert "value" in joined
    assert "venue" in joined
    assert "scannable" in joined

    weak = _candidate(created_at=_days_ago(300), tvl_usd=0.0, languages=())
    weak_score, _ = score_candidate(weak, now=NOW)
    assert weak_score < score


def test_funded_protocol_outranks_a_fresh_repository():
    """Scannability is feasibility; money at stake must lead the queue."""
    protocol = _candidate(
        kind="protocol", source="defillama", source_id="acme",
        created_at=_days_ago(2), tvl_usd=1_000_000.0,
    )
    repository = _candidate(
        kind="repository", source="github", source_id="acme/acme",
        created_at=_days_ago(1), tvl_usd=0.0, languages=("Solidity",),
    )
    assert score_candidate(protocol, now=NOW)[0] > score_candidate(repository, now=NOW)[0]


def test_write_discovery_writes_json_and_latest_digest(tmp_path):
    fetch = lambda url: json.dumps([{"name": "Acme", "url": "https://acme.test"}])
    spec = SourceSpec("feed", "feed.json", kind="bug_bounty", venue="feed",
                      authorization="policy_required")
    report = _run([spec], fetch, tmp_path)
    paths = write_discovery(report, tmp_path / "out")
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert data["note"].startswith("a candidate is a lead")
    assert data["counts"]["new"] == 1
    latest = Path(paths["latest"]).read_text(encoding="utf-8")
    assert "A candidate is a lead" in latest


def test_default_sources_are_the_verified_feeds():
    assert [s.source for s in DEFAULT_SOURCES] == [
        "defillama", "github", "sherlock", "bugcrowd",
    ]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def test_cli_offline_discovers_from_a_local_feed(tmp_path):
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps([
        {"name": "CliFresh", "url": "https://cli.test", "repo_url": "https://github.com/acme/cli"}
    ]), encoding="utf-8")
    out = tmp_path / "out"
    proc = subprocess.run(
        [
            sys.executable, "-m", "blackheart", "watch", "discover",
            "--source", "feed",
            "--feed", f"test={feed}",
            "--feed-kind", "bug_bounty",
            "--no-network",
            "--out", str(out),
            "--ledger", str(out / "ledger.jsonl"),
            "--json",
        ],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["counts"]["new"] == 1
    assert data["records"][0]["name"] == "CliFresh"
    assert data["records"][0]["verdict"] == "CANDIDATE"
    assert (out / "NEW-CANDIDATES.md").is_file()


def test_feed_accepts_an_engagements_wrapper_and_relative_urls():
    payload = {"engagements": [{
        "name": "Acme Bug Bounty",
        "briefUrl": "/engagements/acme",
        "endsAt": "2026-12-31",
    }]}
    out, rejected = parse_feed(
        payload, source="bugcrowd", kind="bug_bounty", venue="bugcrowd",
        authorization="policy_required",
        mapping={"name": "name", "url": "briefUrl", "deadline": "endsAt"},
        url_prefix="https://bugcrowd.com",
    )
    assert not rejected
    assert [c.name for c in out] == ["Acme Bug Bounty"]
    assert out[0].url == "https://bugcrowd.com/engagements/acme"
    assert out[0].deadline.startswith("2026-12-31")


def test_feed_maps_a_sherlock_id_to_a_contest_url():
    payload = {"items": [{
        "id": 1140,
        "title": "Ethereum Fusaka Upgrade",
        "starts_at": 1757948400,
    }]}
    out, rejected = parse_feed(
        payload, source="sherlock", kind="bug_bounty", venue="sherlock",
        authorization="policy_required",
        mapping={"name": "title", "url": "id", "created_at": "starts_at"},
        url_prefix="https://audits.sherlock.xyz/contests/",
    )
    assert not rejected
    assert out[0].name == "Ethereum Fusaka Upgrade"
    assert out[0].url == "https://audits.sherlock.xyz/contests/1140"
    assert out[0].created_at


def test_default_sources_include_live_bounty_programs():
    venues = {spec.venue for spec in DEFAULT_SOURCES}
    assert {"sherlock", "bugcrowd"} <= venues


def test_reseed_reports_candidates_the_ledger_already_saw(tmp_path):
    from blackheart.watch.discover import DiscoveryConfig, SourceSpec, run_discovery

    payload = [{"name": "Seen", "url": "https://seen.test"}]
    source = SourceSpec("feed", "https://feed.test", kind="bug_bounty", venue="test")

    def fetch(url):
        return json.dumps(payload)

    ledger = tmp_path / "ledger.jsonl"
    config = DiscoveryConfig(
        sources=(source,), ledger_path=str(ledger), out_dir=str(tmp_path),
        live=False, min_tvl_usd=0.0,
    )
    assert run_discovery(config, fetch_text=fetch).counts()["new"] == 1
    assert run_discovery(config, fetch_text=fetch).counts()["new"] == 0
    reseed = DiscoveryConfig(
        sources=(source,), ledger_path=str(ledger), out_dir=str(tmp_path),
        live=False, min_tvl_usd=0.0, reseed=True,
    )
    assert run_discovery(reseed, fetch_text=fetch).counts()["new"] == 1
