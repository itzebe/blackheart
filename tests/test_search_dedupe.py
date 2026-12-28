"""Tests for the You.com search cache and the duplicate / known-issue check.

The acceptance bar for this layer is honesty and de-duplication:

  * the same query is never asked twice while its cache entry is fresh;
  * a URL that appears in several queries is counted once;
  * a strong match is ``LIKELY_DUPLICATE`` / ``KNOWN_FIXED``, a weak one is
    ``RELATED``, a searched miss is ``NO_MATCH``, and anything we could not
    search is ``UNKNOWN`` -- never ``NO_MATCH``;
  * a provider failure degrades to ``UNKNOWN`` and never leaks a key;
  * applying a result writes only ``related`` / ``duplicate_of`` and never
    changes the finding's verdict.

Everything runs against a fake searcher; no network and no real key are used.
"""

from __future__ import annotations

import json


from blackheart.findings import FindingRecord
from blackheart.intelligence import (
    QueryCache,
    apply_dedupe,
    build_queries,
    check_duplicate,
    normalise_url,
    score_source,
)
from blackheart.intelligence.providers import RoutedSearch
from blackheart.intelligence.youcom import ErrorKind, IntelResult, Source


# --------------------------------------------------------------------------- #
# Fixtures and helpers
# --------------------------------------------------------------------------- #
def _finding(**overrides) -> FindingRecord:
    fields = dict(
        finding_id="FB-04",
        title="Unprivileged uint128 overflow panic in module withdraw",
        target="Fractal Bitcoin BRC-20 swap indexer (fractal-bitcoin/fractal-indexer)",
        component="api/lib/brc20_swap/indexer/module_withdraw.go :: ProcessInscribeWithdraw",
        category="denial-of-service (integer overflow panic)",
        vulnerable_implementation=("ReadyToWithdrawAmount = ReadyToWithdrawAmount.Add("
                                   "balanceWithdraw) with no balance check"),
        why_controls_failed="uint128.Add panics on carry",
    )
    fields.update(overrides)
    return FindingRecord(**fields)


def _source(url: str, title: str, snippets=(), provider="you.com") -> Source:
    return Source(url=url, title=title, snippets=list(snippets), provider=provider)


class FakeSearcher:
    """A deterministic stand-in for :class:`SearchRouter`."""

    def __init__(self, by_query=None, *, raise_exc: Exception | None = None):
        self.by_query = by_query or {}
        self.raise_exc = raise_exc
        self.calls = 0
        self.queries: list[str] = []

    def search(self, query, *, count, order, allow_fallback, timeout):
        self.calls += 1
        self.queries.append(query)
        if self.raise_exc is not None:
            raise self.raise_exc
        result = IntelResult(operation="search", ok=True, provider="you.com",
                             query=query)
        result.sources = list(self.by_query.get(query, []))
        return RoutedSearch(ok=True, provider="you.com", result=result)


MATCHING = _source(
    "https://github.com/fractal-bitcoin/fractal-indexer/issues/1",
    "ProcessInscribeWithdraw uint128 overflow panic in module withdraw",
    ["ReadyToWithdrawAmount.Add panics on overflow"],
)
UNRELATED = _source("https://example.com/weather", "Tomorrow's weather forecast")


# --------------------------------------------------------------------------- #
# Query building and URL identity
# --------------------------------------------------------------------------- #
def test_build_queries_is_focused_unique_and_capped():
    queries = build_queries(_finding())
    assert 1 <= len(queries) <= 3
    assert any("ProcessInscribeWithdraw" in q for q in queries)
    assert len({q.lower() for q in queries}) == len(queries)


def test_normalise_url_collapses_tracking_and_host_case():
    assert normalise_url("https://www.GitHub.com/a/b/?utm_source=x&ref=y#frag") == \
        "https://github.com/a/b"
    assert normalise_url("") == ""
    assert normalise_url("not a url") == ""


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def test_matching_source_scores_above_unrelated_and_is_strong():
    finding = _finding()
    matching, _ = score_source(finding, MATCHING)
    unrelated, _ = score_source(finding, UNRELATED)
    assert matching > unrelated
    assert matching >= 0.5
    assert unrelated < 0.2


def test_score_explains_itself():
    _, reason = score_source(_finding(), MATCHING)
    assert "component" in reason or "shared" in reason


# --------------------------------------------------------------------------- #
# Status classification
# --------------------------------------------------------------------------- #
def test_strong_match_is_likely_duplicate():
    fake = FakeSearcher({build_queries(_finding())[0]: [MATCHING]})
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status == "LIKELY_DUPLICATE"
    assert result.searched is True
    assert result.top is not None and result.top.url == MATCHING.url
    hints = result.gate_hints()
    assert hints["known_or_fixed"] is None
    assert hints["duplicate_check"] == f"possible known issue: {MATCHING.url}"


def test_fix_wording_is_known_fixed():
    fixed = _source("https://github.com/fractal-bitcoin/fractal-indexer/pull/9",
                    "Fixed: ProcessInscribeWithdraw uint128 overflow panic (CVE-2026-1234)",
                    ["patched in module_withdraw.go"])
    fake = FakeSearcher({build_queries(_finding())[0]: [fixed]})
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status == "KNOWN_FIXED"
    assert result.duplicate is True


def test_weak_overlap_is_related():
    weak = _source("https://example.com/post", "fractal-indexer integer overflow notes")
    fake = FakeSearcher({build_queries(_finding())[0]: [weak]})
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status == "RELATED"
    assert result.duplicate is False


def test_generic_class_article_is_never_a_duplicate():
    generic = _source("https://example.com/rust-overflow",
                      "Myths and legends about integer overflow in Rust",
                      ["attempt to add with overflow"])
    fake = FakeSearcher({build_queries(_finding())[0]: [generic]})
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status in ("RELATED", "NO_MATCH")
    assert result.status not in ("LIKELY_DUPLICATE", "KNOWN_FIXED")


def test_searched_without_overlap_is_no_match():
    fake = FakeSearcher({build_queries(_finding())[0]: [UNRELATED]})
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status == "NO_MATCH"
    assert result.searched is True
    assert result.gate_hints()["known_or_fixed"] is None


def test_provider_failure_is_unknown_not_no_match():
    fake = FakeSearcher(raise_exc=RuntimeError("network down"))
    result = check_duplicate(_finding(), searcher=fake)
    assert result.status == "UNKNOWN"
    assert result.searched is False
    assert result.gate_hints()["duplicate_check"] == "not searched"


def test_provider_error_redacts_a_key():
    fake = FakeSearcher(raise_exc=RuntimeError("bad key ydc-abc123456789 rejected"))
    result = check_duplicate(_finding(), searcher=fake)
    text = result.reason + " " + " ".join(result.limitations)
    assert "ydc-abc123456789" not in text
    assert "<redacted>" in text


def test_same_url_across_queries_is_counted_once():
    finding = _finding()
    q1, q2 = build_queries(finding)[:2]
    fake = FakeSearcher({q1: [MATCHING], q2: [MATCHING]})
    result = check_duplicate(finding, searcher=fake)
    assert len(result.matches) == 1


# --------------------------------------------------------------------------- #
# Cache: no duplicate requests
# --------------------------------------------------------------------------- #
def test_cache_prevents_a_second_request(tmp_path):
    finding = _finding()
    cache = QueryCache(tmp_path, ttl=3600)
    fake = FakeSearcher({build_queries(finding)[0]: [MATCHING]})
    first = check_duplicate(finding, searcher=fake, cache=cache)
    calls_after_first = fake.calls
    second = check_duplicate(finding, searcher=fake, cache=cache)
    assert fake.calls == calls_after_first          # every query served locally
    assert first.status == second.status == "LIKELY_DUPLICATE"


def test_cache_ttl_expiry(tmp_path):
    now = [1000.0]
    cache = QueryCache(tmp_path, ttl=10, clock=lambda: now[0])
    result = IntelResult(operation="search", ok=True, provider="you.com")
    result.sources = [MATCHING]
    cache.put("key", result)
    assert cache.get("key") is not None
    now[0] += 11
    assert cache.get("key") is None


def test_cache_corrupt_entry_is_a_miss(tmp_path):
    cache = QueryCache(tmp_path, ttl=3600)
    path = cache._path("key")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")
    assert cache.get("key") is None


def test_cache_round_trips_sources(tmp_path):
    cache = QueryCache(tmp_path, ttl=3600)
    result = IntelResult(operation="search", ok=True, provider="you.com")
    result.sources = [MATCHING]
    cache.put("key", result)
    restored = cache.get("key")
    assert restored is not None
    assert restored.sources[0].url == MATCHING.url
    assert restored.sources[0].title == MATCHING.title


# --------------------------------------------------------------------------- #
# Applying a result
# --------------------------------------------------------------------------- #
def test_apply_records_links_without_changing_the_verdict():
    record = _finding()
    verdict = record.status
    result = check_duplicate(record, searcher=FakeSearcher(
        {build_queries(record)[0]: [MATCHING]}))
    added = apply_dedupe(record, result, mark_duplicate=True)
    assert added == 1
    assert record.related == [MATCHING.url]
    assert record.duplicate_of == MATCHING.url
    assert record.status == verdict
    # Idempotent: a second apply adds nothing.
    assert apply_dedupe(record, result, mark_duplicate=True) == 0


def test_result_serialises_with_gate_hints():
    result = check_duplicate(_finding(), searcher=FakeSearcher(
        {build_queries(_finding())[0]: [MATCHING]}))
    payload = result.to_dict()
    assert payload["status"] == "LIKELY_DUPLICATE"
    # A strong match does not *claim* the program knows the issue (only
    # ``assume_known`` does), and it must not clear the novelty gate.
    assert payload["gate"]["known_or_fixed"] is None
    assert payload["gate"]["duplicate_check"].startswith("possible known issue:")
    assert json.dumps(payload)  # JSON-serialisable
    assert "lead, not a verdict" in " ".join(payload["limitations"])


# --------------------------------------------------------------------------- #
# A thin search is not novelty: only a substantive provider can say NO_MATCH
# --------------------------------------------------------------------------- #

class _ThinSearcher:
    """A keyless entity API: it answers, but it indexes no vulnerability report."""

    provider = "wikipedia"

    def __init__(self):
        self.calls = 0

    def search(self, query, *, count, order, allow_fallback, timeout):
        self.calls += 1
        result = IntelResult(operation="search", ok=True, provider=self.provider,
                             query=query)
        result.sources = []
        return RoutedSearch(ok=True, provider=self.provider, result=result)


def test_a_thin_only_search_is_unknown_and_the_gate_refuses_it():
    from blackheart.bounty.gate import duplicate_check_established

    result = check_duplicate(_finding(), searcher=_ThinSearcher())
    assert result.searched is True
    assert result.status == "UNKNOWN"
    assert "never NO_MATCH" in result.reason
    hint = result.gate_hints()["duplicate_check"]
    assert hint.startswith("searched only by thin providers")
    assert duplicate_check_established(hint)[0] is False


def test_a_substantive_empty_search_is_no_match_and_the_gate_accepts_it():
    from blackheart.bounty.gate import duplicate_check_established

    result = check_duplicate(_finding(), searcher=FakeSearcher())
    assert result.status == "NO_MATCH" and result.searched
    hint = result.gate_hints()["duplicate_check"]
    assert hint == "searched, no strong match"
    assert duplicate_check_established(hint)[0] is True


def test_a_keyless_nvd_search_is_substantive_not_thin():
    """NVD indexes public CVEs, so its empty answer is a real search, not a thin one."""
    from blackheart.bounty.gate import duplicate_check_established

    class _NvdOnly:
        provider = "nvd"

        def search(self, query, *, count, order, allow_fallback, timeout):
            result = IntelResult(operation="search", ok=True, provider="nvd",
                                 query=query)
            result.sources = []
            return RoutedSearch(ok=True, provider="nvd", result=result)

    result = check_duplicate(_finding(), searcher=_NvdOnly())
    assert result.status == "NO_MATCH" and result.searched
    hint = result.gate_hints()["duplicate_check"]
    assert hint == "searched, no strong match"
    assert duplicate_check_established(hint)[0] is True


def test_a_dead_primary_falls_through_to_a_keyless_provider(monkeypatch):
    """A configured-but-out-of-credit primary must not turn the check into no-search."""
    import blackheart.intelligence.providers as providers

    calls: list[str] = []

    class _Dead:
        name = "you.com"
        requires_key = True
        paid = False

        def available(self):
            return True

        def search(self, query, *, count=10, **kwargs):
            calls.append("you.com")
            r = IntelResult(operation="search", query=query, provider="you.com")
            r.error = "HTTP 402: payment required"
            r.error_kind = ErrorKind.PAYMENT_REQUIRED
            return r

    class _Live:
        name = "github"
        requires_key = False
        paid = False

        def available(self):
            return True

        def search(self, query, *, count=10, **kwargs):
            calls.append("github")
            r = IntelResult(operation="search", ok=True, query=query, provider="github")
            r.sources = []
            return r

    registry = providers.ProviderRegistry()
    registry._providers = {"you.com": _Dead(), "github": _Live()}
    router = providers.SearchRouter(registry=registry)
    routed = router.search("Vault reentrancy", allow_fallback=True)
    assert routed.ok and routed.provider == "github"
    assert calls == ["you.com", "github"]


class _Cache:
    """A cache that already holds a thin-provider answer."""

    def __init__(self, hit):
        self.hit = hit
        self.puts = 0

    @staticmethod
    def key(query, **kwargs):
        return "k"

    def get(self, key):
        return self.hit

    def put(self, key, result):
        self.puts += 1


def test_a_cached_thin_answer_is_not_served_to_a_novelty_question():
    thin = IntelResult(operation="search", ok=True, provider="wikipedia", query="q")
    thin.sources = []
    cache = _Cache(thin)
    searcher = FakeSearcher()
    result = check_duplicate(_finding(), searcher=searcher, cache=cache)
    assert searcher.calls >= 1, "the thin cached answer was served instead of re-searching"
    assert result.status == "NO_MATCH"
    assert cache.puts >= 1


def test_a_cached_failure_is_not_served_as_the_current_result():
    """A past outage must not be replayed as an answer on a later check."""
    failed = IntelResult(operation="search", provider="you.com", query="q")
    failed.error = "HTTP 402: payment required"
    cache = _Cache(failed)
    searcher = FakeSearcher()
    result = check_duplicate(_finding(), searcher=searcher, cache=cache)
    assert searcher.calls >= 1
    assert result.searched is True and result.status == "NO_MATCH"
