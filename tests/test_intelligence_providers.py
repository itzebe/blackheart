"""Tests for the external-intelligence provider layer and its resilience.

These run against a local mock HTTP server that speaks the real shapes, so the
provider code (request building, error classification, retries, fallback,
provenance, disagreement) is exercised with no network and no spend. The
keyless providers are pointed at the same mock so their parsing is tested too.

"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from blackheart.intelligence.providers import (
    CisaKevProvider,
    DefiLlamaProvider,
    DuckDuckGoProvider,
    GhsaProvider,
    GitHubProvider,
    HackerNewsProvider,
    NvdProvider,
    OpenChainProvider,
    OsvProvider,
    ProviderRegistry,
    SearchRouter,
    StackExchangeProvider,
    WikipediaProvider,
)
from blackheart.intelligence.types import ErrorKind

# --------------------------------------------------------------------------- #
# A configurable mock server
# --------------------------------------------------------------------------- #

class _Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[dict]] = []
    # path -> (status, body) or a callable(handler) for custom behaviour.
    routes: ClassVar[dict[str, object]] = {}
    counters: ClassVar[dict[str, int]] = {}
    sleep_s: float = 0.0

    def log_message(self, *a):  # silence
        pass

    def _respond(self, status: int, obj) -> None:
        body = obj if isinstance(obj, (bytes, str)) else json.dumps(obj)
        body = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}
        self._dispatch(body)

    def _dispatch(self, body=None):
        path = self.path.split("?", 1)[0]
        _Handler.seen.append({"path": path, "url": self.path,
                              "headers": dict(self.headers), "body": body})
        _Handler.counters[path] = _Handler.counters.get(path, 0) + 1
        if _Handler.sleep_s:
            time.sleep(_Handler.sleep_s)
        route = _Handler.routes.get(path)
        if route is None:
            # match by suffix (the providers use query strings/prefixes)
            for key, val in _Handler.routes.items():
                if path.endswith(key):
                    route = val
                    break
        if route is None:
            return self._respond(404, {"detail": "not found"})
        if callable(route):
            return route(self)
        status, obj = route
        return self._respond(status, obj)


@pytest.fixture
def mock_server(monkeypatch):
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    _Handler.seen = []
    _Handler.counters = {}
    _Handler.routes = {}
    _Handler.sleep_s = 0.0
    # Point the keyless provider bases here.
    monkeypatch.setattr(DuckDuckGoProvider, "BASE", f"{base}/ddg")
    monkeypatch.setattr(WikipediaProvider, "BASE", f"{base}/wiki")
    monkeypatch.setattr(GitHubProvider, "BASE", f"{base}/gh")
    monkeypatch.setattr(NvdProvider, "BASE", f"{base}/nvd")
    monkeypatch.setattr(StackExchangeProvider, "BASE", f"{base}/se")
    monkeypatch.setattr(HackerNewsProvider, "BASE", f"{base}/hn")
    monkeypatch.setattr(CisaKevProvider, "URL", f"{base}/kev")
    monkeypatch.setattr(OsvProvider, "URL", f"{base}/osv")
    monkeypatch.setattr(OsvProvider, "VULN_URL", f"{base}/osv/vulns/")
    monkeypatch.setattr(NvdProvider, "EPSS_URL", f"{base}/epss")
    monkeypatch.setattr("blackheart.prior_art._API", f"{base}/ghsa")
    monkeypatch.setattr(OpenChainProvider, "URL", f"{base}/openchain")
    _Handler.routes["/ghsa"] = (200, [])
    _Handler.routes["/openchain"] = (200, {"ok": True, "result": {"function": {}}})

    # The incident corpus is large and has its own tests; a routed search must
    # not reach the network here. A test that exercises DeFiLlama replaces this.
    import blackheart.lessons.incident_classes as incident_classes

    monkeypatch.setattr(
        incident_classes, "fetch_hacks",
        lambda url, **kwargs: ("SOURCE_UNAVAILABLE", [], "disabled in tests"))
    try:
        yield base
    finally:
        srv.shutdown()


_DDG_OK = (200, {"Heading": "Reentrancy", "AbstractURL": "https://ddg.test/r",
                 "AbstractText": "A reentrancy is...",
                 "RelatedTopics": [{"FirstURL": "https://ddg.test/1",
                                    "Text": "Topic one - detail"}]})
_WIKI_OK = (200, {"query": {"search": [
    {"title": "Reentrancy attack", "snippet": "an <span>attack</span> class"},
]}})

_NVD_OK = (200, {"totalResults": 1, "vulnerabilities": [
    {"cve": {"id": "CVE-2016-10707", "descriptions": [
        {"lang": "es", "value": "una descripcion"},
        {"lang": "en", "value": "A reentrancy issue in a smart contract."},
    ]}},
]})

_SE_OK = (200, {"items": [
    {"title": "How to avoid reentrancy&#39;s checks-effects-interactions bug?",
     "link": "https://stackoverflow.test/q/1",
     "body": "<p>Use <code>nonReentrant</code> &amp; checks first.</p>",
     "tags": ["solidity", "reentrancy"]},
], "quota_remaining": 299})

_HN_OK = (200, {"nbHits": 1, "hits": [
    {"objectID": "123", "title": "A reentrancy post-mortem",
     "url": "https://news.test/reentrancy",
     "points": 42, "num_comments": 7,
     "story_text": "<p>How the &amp; bug drained the pool.</p>"},
]})


# --------------------------------------------------------------------------- #
# Error classification (mission requirement 8)
# --------------------------------------------------------------------------- #

def test_wikipedia_provider_parses_and_tags(mock_server):
    _Handler.routes["/wiki"] = _WIKI_OK
    r = WikipediaProvider().search("reentrancy")
    assert r.ok and r.provider == "wikipedia"
    assert r.sources[0].provider == "wikipedia"
    assert r.sources[0].url.startswith("https://en.wikipedia.org/wiki/")
    assert "<span>" not in r.sources[0].snippets[0]  # markup stripped


def test_wikipedia_provider_sends_a_descriptive_user_agent(mock_server):
    # Wikimedia rate-limits generic User-Agents with HTTP 429; the provider must
    # send the descriptive UA its policy asks for. Regression for a live 429.
    _Handler.routes["/wiki"] = _WIKI_OK
    WikipediaProvider().search("reentrancy")
    seen = [s for s in _Handler.seen if s["path"] == "/wiki"]
    assert seen, "wikipedia request was not made"
    ua = seen[-1]["headers"].get("User-Agent", "")
    assert "BlackheartSecurityResearch" in ua
    assert "github.com/itzebe/blackheart" in ua


def test_duckduckgo_provider_parses_abstract_and_topics(mock_server):
    _Handler.routes["/ddg"] = _DDG_OK
    r = DuckDuckGoProvider().search("reentrancy")
    assert r.ok and r.provider == "duckduckgo"
    assert r.sources and all(s.provider == "duckduckgo" for s in r.sources)


def test_duckduckgo_empty_is_ok_not_a_failure(mock_server):
    # The Instant Answer API genuinely returns nothing for many queries; that is
    # an honest empty result, not a fabricated one and not an error.
    _Handler.routes["/ddg"] = (200, {"RelatedTopics": []})
    r = DuckDuckGoProvider().search("obscure technical query")
    assert r.ok is True and r.sources == [] and r.warnings


def test_duckduckgo_server_error_is_a_failure(mock_server):
    _Handler.routes["/ddg"] = (500, {"err": "boom"})
    r = DuckDuckGoProvider().search("x")
    assert r.ok is False and r.error_kind == ErrorKind.SERVER_ERROR


# --------------------------------------------------------------------------- #
# Registry + fallback (mission requirement: >=2 usable free providers)
# --------------------------------------------------------------------------- #

def test_registry_lists_every_keyless_provider(mock_server):
    reg = ProviderRegistry()
    assert set(reg.names()) == {"github", "nvd", "cisa-kev", "osv", "ghsa",
                                "defillama", "openchain", "stackexchange",
                                "hackernews", "duckduckgo", "wikipedia"}
    assert "you.com" not in reg.names()
    statuses = {s.name: s for s in reg.status()}
    for name in reg.names():
        assert statuses[name].requires_key is False
        assert statuses[name].available


def test_default_order_is_keyless_and_starts_with_a_substantive_source():
    from blackheart.intelligence.providers import DEFAULT_ORDER, SUBSTANTIVE_PROVIDERS
    assert DEFAULT_ORDER[0] == "github"
    assert "you.com" not in DEFAULT_ORDER
    assert "ghsa" in DEFAULT_ORDER and "openchain" in DEFAULT_ORDER
    assert DEFAULT_ORDER[-1] == "defillama"
    assert SUBSTANTIVE_PROVIDERS == frozenset(
        {"github", "nvd", "cisa-kev", "osv", "ghsa"})


def test_github_provider_parses_issues_and_carries_a_token(mock_server, monkeypatch):
    _Handler.routes["/gh"] = (200, {"items": [
        {"html_url": "https://github.test/acme/vault/issues/7",
         "title": "Reentrancy in withdraw", "body": "drains the balance"},
    ]})
    monkeypatch.setenv("GITHUB_TOKEN", "gh-token")
    r = GitHubProvider().search("ingest:Vault vulnerability")
    assert r.ok and [s.url for s in r.sources] == ["https://github.test/acme/vault/issues/7"]
    assert r.sources[0].provider == "github" and "drains" in r.sources[0].description
    sent = [s for s in _Handler.seen if s["path"] == "/gh"][-1]
    assert sent["headers"].get("Authorization") == "Bearer gh-token"
    # The engine's ``name:`` separator must not reach GitHub as a qualifier.
    from blackheart.intelligence.providers import _github_query

    assert _github_query("ingest:Vault vulnerability") == \
        "ingest Vault vulnerability is:issue"


def test_github_provider_without_a_token_is_still_usable(mock_server, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _Handler.routes["/gh"] = (200, {"items": []})
    r = GitHubProvider().search("Vault reentrancy")
    assert r.ok and r.sources == [] and r.warnings


def test_nvd_provider_parses_cves_with_a_detail_url(mock_server):
    _Handler.routes["/nvd"] = _NVD_OK
    r = NvdProvider().search("smart contract reentrancy")
    assert r.ok and r.provider == "nvd"
    assert len(r.sources) == 1
    src = r.sources[0]
    assert src.url == "https://nvd.nist.gov/vuln/detail/CVE-2016-10707"
    assert "CVE-2016-10707" in src.title
    # The English description is chosen, never the first language in the list.
    assert src.description == "A reentrancy issue in a smart contract."
    assert src.provider == "nvd"


def test_nvd_empty_is_ok_with_a_warning_not_a_failure(mock_server):
    _Handler.routes["/nvd"] = (200, {"totalResults": 0, "vulnerabilities": []})
    r = NvdProvider().search("a query with no cve")
    assert r.ok is True and r.sources == []
    assert r.warnings and "totalResults=0" in r.warnings[0]


def test_nvd_server_error_is_a_failure(mock_server):
    _Handler.routes["/nvd"] = (503, {"e": "down"})
    r = NvdProvider().search("reentrancy")
    assert r.ok is False and r.error_kind == ErrorKind.SERVER_ERROR


def test_nvd_keywords_drop_engine_qualifiers_and_are_bounded():
    from blackheart.intelligence.providers import _nvd_keywords

    assert _nvd_keywords("ingest:Vault reentrancy") == "ingest Vault reentrancy"
    assert len(_nvd_keywords(" ".join(f"w{i}" for i in range(40))).split()) == 10


def test_stackexchange_provider_parses_and_decodes_html(mock_server):
    _Handler.routes["/se"] = _SE_OK
    r = StackExchangeProvider().search("reentrancy solidity")
    assert r.ok and r.provider == "stackexchange"
    src = r.sources[0]
    assert src.url == "https://stackoverflow.test/q/1"
    assert "&#39;" not in src.title and "reentrancy's" in src.title
    assert "<code>" not in src.description and "&amp;" not in src.description
    assert "nonReentrant" in src.description
    assert src.provider == "stackexchange"


def test_stackexchange_empty_is_ok_with_a_warning(mock_server):
    _Handler.routes["/se"] = (200, {"items": [], "quota_remaining": 0})
    r = StackExchangeProvider().search("nothing here")
    assert r.ok is True and r.sources == []
    assert any("no matching questions" in w for w in r.warnings)
    assert any("quota exhausted" in w for w in r.warnings)


def test_stackexchange_site_is_configurable(monkeypatch):
    captured = {}

    def fake_get(self, url, *, timeout, **kwargs):
        captured["url"] = url
        return ({"items": [], "quota_remaining": 10}, 200, "", "")

    monkeypatch.setattr(StackExchangeProvider, "_get_json", fake_get)
    monkeypatch.setenv("BLACKHEART_STACKEXCHANGE_SITE", "security")
    StackExchangeProvider().search("x")
    assert "site=security" in captured["url"]


def test_hackernews_provider_parses_stories_and_decodes_html(mock_server):
    _Handler.routes["/hn"] = _HN_OK
    r = HackerNewsProvider().search("reentrancy")
    assert r.ok and r.provider == "hackernews"
    src = r.sources[0]
    assert src.url == "https://news.test/reentrancy"
    assert src.title == "A reentrancy post-mortem"
    assert "&amp;" not in src.description and "drained the pool" in src.description
    assert src.provider == "hackernews"


def test_hackernews_falls_back_to_the_item_url_and_is_honest_when_empty(mock_server):
    _Handler.routes["/hn"] = (200, {"hits": [
        {"objectID": "999", "title": "Ask HN: audit this", "points": 3},
    ]})
    r = HackerNewsProvider().search("audit")
    assert r.ok and r.sources[0].url == "https://news.ycombinator.com/item?id=999"
    assert "3 points" in r.sources[0].description

    _Handler.routes["/hn"] = (200, {"hits": []})
    empty = HackerNewsProvider().search("nothing")
    assert empty.ok is True and empty.sources == []
    assert any("no matching stories" in w for w in empty.warnings)


# --------------------------------------------------------------------------- #
# CISA KEV, OSV, and NVD/EPSS enrichment
# --------------------------------------------------------------------------- #

_KEV_OK = (200, {"vulnerabilities": [
    {"cveID": "CVE-2024-21887", "vendorProject": "Ivanti",
     "product": "Connect Secure", "vulnerabilityName": "Command injection",
     "shortDescription": "An authenticated command injection.",
     "knownRansomwareCampaignUse": "Known", "dueDate": "2024-02-02",
     "dateAdded": "2024-01-10"},
    {"cveID": "CVE-2023-0001", "vendorProject": "Other",
     "product": "Thing", "vulnerabilityName": "Unrelated",
     "shortDescription": "Not the query.", "dateAdded": "2023-01-01"},
]})

_OSV_OK = (200, {"vulns": [
    {"id": "GHSA-aaaa", "summary": "Prototype pollution in requests-like package",
     "details": "details", "aliases": ["CVE-2024-1234"]},
    {"id": "GHSA-aaaa", "summary": "duplicate", "aliases": []},
]})


def test_cisa_kev_matches_an_exploited_cve_and_keeps_its_status(mock_server):
    _Handler.routes["/kev"] = _KEV_OK
    r = CisaKevProvider().search("ivanti command injection")
    assert r.ok and r.provider == "cisa-kev"
    assert len(r.sources) == 1
    src = r.sources[0]
    assert src.url.endswith("CVE-2024-21887")
    assert "Known" in src.description and "due=2024-02-02" in src.description


def test_cisa_kev_empty_is_ok_with_a_warning(mock_server):
    _Handler.routes["/kev"] = (200, {"vulnerabilities": []})
    r = CisaKevProvider().search("nothing matches")
    assert r.ok is True and r.sources == []
    assert r.warnings and "no exploited vulnerability" in r.warnings[0]


def test_osv_prefixed_query_returns_advisories(mock_server):
    _Handler.routes["/osv"] = _OSV_OK
    r = OsvProvider().search("pypi:requests")
    assert r.ok and r.provider == "osv"
    assert len(r.sources) == 1
    src = r.sources[0]
    assert src.url.endswith("GHSA-aaaa")
    assert "CVE-2024-1234" in src.description


def test_osv_bare_package_tries_pypi_and_npm(mock_server):
    _Handler.routes["/osv"] = _OSV_OK
    r = OsvProvider().search("lodash")
    assert r.ok and len(r.sources) == 1
    assert _Handler.counters.get("/osv", 0) == 2


def test_osv_cve_query_uses_the_vulnerability_endpoint(mock_server):
    _Handler.routes["/osv/vulns/CVE-2024-1234"] = (200, {
        "id": "CVE-2024-1234", "summary": "A CVE-shaped OSV record",
        "aliases": ["GHSA-aaaa"],
    })
    r = OsvProvider().search("CVE-2024-1234")
    assert r.ok and r.sources[0].url.endswith("CVE-2024-1234")
    assert _Handler.counters.get("/osv/vulns/CVE-2024-1234", 0) == 1


_GHSA_OK = (200, [{
    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
    "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
    "summary": "Prototype pollution in a request parser",
    "description": "A crafted body pollutes Object.prototype.",
    "severity": "high",
    "identifiers": [{"type": "CVE", "value": "CVE-2024-1234"}],
    "published_at": "2024-01-02T03:04:05Z",
}])


def test_ghsa_provider_resolves_an_ecosystem_package(mock_server):
    _Handler.routes["/ghsa"] = _GHSA_OK
    r = GhsaProvider().search("pypi:requests")
    assert r.ok and r.provider == "ghsa"
    src = r.sources[0]
    assert src.url == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
    assert src.provider == "ghsa"
    assert "high" in src.description and "CVE-2024-1234" in src.description
    seen = [s for s in _Handler.seen if s["path"] == "/ghsa"][-1]
    assert "affects=requests" in seen["url"] and "ecosystem=pip" in seen["url"]


def test_ghsa_refuses_a_sentence_before_a_request(mock_server):
    before = _Handler.counters.get("/ghsa", 0)
    r = GhsaProvider().search("reentrancy in a vault")
    assert r.ok is False
    assert r.error_kind == ErrorKind.INVALID_REQUEST
    assert _Handler.counters.get("/ghsa", 0) == before


_OPENCHAIN_OK = (200, {"ok": True, "result": {"function": {
    "0xdeadbeef": [{"name": "drain()", "filtered": False,
                    "hasVerifiedContract": True}],
}}})


def test_openchain_provider_names_a_selector(mock_server):
    _Handler.routes["/openchain"] = _OPENCHAIN_OK
    r = OpenChainProvider().search("0xDEADBEEF")
    assert r.ok and r.provider == "openchain"
    assert r.sources[0].title.endswith("drain()")
    assert "0xdeadbeef" in r.sources[0].description


def test_openchain_provider_refuses_a_query_that_is_not_a_selector(mock_server):
    before = _Handler.counters.get("/openchain", 0)
    r = OpenChainProvider().search("reentrancy")
    assert r.ok is False and r.error_kind == ErrorKind.INVALID_REQUEST
    assert _Handler.counters.get("/openchain", 0) == before


def test_openchain_empty_is_ok_with_a_warning(mock_server):
    _Handler.routes["/openchain"] = (200, {"ok": True, "result": {
        "function": {"0xdeadbeef": []}}})
    r = OpenChainProvider().search("0xdeadbeef")
    assert r.ok is True and r.sources == [] and r.warnings


def test_defillama_provider_matches_an_incident_and_keeps_the_facts(
        mock_server, monkeypatch):
    import blackheart.lessons.incident_classes as incident_classes

    records = [{
        "date": 1700000000, "name": "Example Fixture", "classification": "Access Control",
        "technique": "Missing authorization", "amount": 1250000,
        "chain": ["Ethereum"], "targetType": "DeFi",
        "description": "A public initializer let the attacker take ownership.",
        "source": "https://example.test/incident",
    }]
    monkeypatch.setattr(incident_classes, "fetch_hacks",
                        lambda url, **kwargs: ("FRESH", records, "1 record"))
    r = DefiLlamaProvider().search("missing authorization")
    assert r.ok and r.provider == "defillama"
    src = r.sources[0]
    assert src.url == "https://example.test/incident"
    assert "Example Fixture" in src.title
    assert "$1,250,000" in src.description and "Ethereum" in src.description


def test_defillama_unavailable_is_a_failure_not_an_empty_corpus(mock_server,
                                                               monkeypatch):
    import blackheart.lessons.incident_classes as incident_classes

    monkeypatch.setattr(incident_classes, "fetch_hacks",
                        lambda url, **kwargs: ("SOURCE_UNAVAILABLE", [], "feed down"))
    r = DefiLlamaProvider().search("reentrancy")
    assert r.ok is False and r.error_kind == ErrorKind.NETWORK
    assert "feed down" in r.error


def test_nvd_enriches_with_epss(mock_server):
    _Handler.routes["/nvd"] = _NVD_OK
    _Handler.routes["/epss"] = (200, {"data": [
        {"cve": "CVE-2016-10707", "epss": "0.91234", "percentile": "0.99"},
    ]})
    r = NvdProvider().search("smart contract reentrancy")
    assert r.ok and "EPSS 91.2%" in r.sources[0].description


def test_epss_failure_does_not_fail_the_nvd_search(mock_server):
    _Handler.routes["/nvd"] = _NVD_OK
    _Handler.routes["/epss"] = (500, {"e": "down"})
    r = NvdProvider().search("smart contract reentrancy")
    assert r.ok and "EPSS" not in r.sources[0].description


def test_router_uses_nvd_as_a_keyless_substantive_fallback(monkeypatch, mock_server):
    # The thin entity APIs have nothing: NVD is a real corpus, so it must
    # answer and be preferred over an empty result.
    _Handler.routes["/nvd"] = _NVD_OK
    _Handler.routes["/ddg"] = (200, {"RelatedTopics": []})
    _Handler.routes["/wiki"] = (200, {"query": {"search": []}})
    out = SearchRouter(ProviderRegistry()).search("smart contract reentrancy")
    assert out.ok and out.provider == "nvd"
    assert out.result is not None and out.result.sources[0].provider == "nvd"


def test_nvd_is_substantive_but_stackexchange_is_prior_art():
    from blackheart.intelligence.providers import SUBSTANTIVE_PROVIDERS

    assert "nvd" in SUBSTANTIVE_PROVIDERS
    assert "stackexchange" not in SUBSTANTIVE_PROVIDERS


def test_router_uses_nvd_as_a_substantive_source(mock_server, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _Handler.routes["/gh"] = (200, {"items": []})
    _Handler.routes["/nvd"] = _NVD_OK
    out = SearchRouter(ProviderRegistry()).search("smart contract reentrancy")
    assert out.ok and out.provider == "nvd"
    assert out.result is not None and out.result.sources[0].provider == "nvd"


def test_router_falls_back_on_provider_outage(mock_server, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _Handler.routes["/gh"] = (500, {"detail": "down"})
    _Handler.routes["/nvd"] = _NVD_OK
    out = SearchRouter(ProviderRegistry()).search("reentrancy")
    assert out.ok and out.provider == "nvd"
    first = out.attempts[0]
    assert first["provider"] == "github" and first["ok"] is False
    assert first["error_kind"] == ErrorKind.SERVER_ERROR


def test_router_asks_openchain_first_for_a_selector(mock_server):
    _Handler.routes["/openchain"] = _OPENCHAIN_OK
    out = SearchRouter(ProviderRegistry()).search("0xdeadbeef")
    assert out.ok and out.provider == "openchain"
    assert out.attempts[0]["provider"] == "openchain"
    assert "drain()" in out.result.sources[0].description


def test_router_prefers_a_provider_with_results_over_an_empty_one(mock_server,
                                                                  monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _Handler.routes["/gh"] = (200, {"items": []})
    _Handler.routes["/nvd"] = (200, {"totalResults": 0, "vulnerabilities": []})
    _Handler.routes["/se"] = (200, {"items": [], "quota_remaining": 10})
    _Handler.routes["/hn"] = (200, {"hits": []})
    _Handler.routes["/ddg"] = (200, {"RelatedTopics": []})
    _Handler.routes["/wiki"] = _WIKI_OK
    out = SearchRouter(ProviderRegistry()).search("reentrancy")
    assert out.ok and out.provider == "wikipedia"


def test_router_reports_failure_honestly_when_all_fail(mock_server):
    for path in ("/gh", "/nvd", "/kev", "/osv", "/se", "/hn", "/ddg", "/wiki",
                 "/ghsa", "/openchain"):
        _Handler.routes[path] = (500, {"e": "x"})
    out = SearchRouter(ProviderRegistry()).search("x")
    assert out.ok is False
    assert out.result is None or out.result.sources == []
    assert all(a.get("ok") is False for a in out.attempts if not a.get("skipped"))


def test_cross_check_records_disagreement_not_a_forced_winner(mock_server,
                                                              monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    _Handler.routes["/gh"] = (200, {"items": [
        {"html_url": "https://a.test/1", "title": "A", "body": ""},
    ]})
    _Handler.routes["/wiki"] = _WIKI_OK
    out = SearchRouter(ProviderRegistry()).search("reentrancy", cross_check=True)
    assert out.ok and out.provider == "github"
    by_provider = {d["provider"]: d for d in out.disagreements if d.get("ok")}
    assert "wikipedia" in by_provider
    wiki = by_provider["wikipedia"]
    assert wiki["only_in_primary"] == ["https://a.test/1"]
    assert wiki["only_in_other"]
    assert wiki["shared"] == []


# --------------------------------------------------------------------------- #
# Project bootstrap / inheritance (mission: future projects inherit it)
# --------------------------------------------------------------------------- #

def test_bootstrap_writes_a_keyless_env_template_without_a_secret(tmp_path,
                                                                  monkeypatch):
    from blackheart.intelligence.bootstrap import bootstrap_project

    monkeypatch.setenv("YDC_API_KEY", "ydc-secret-value")
    res = bootstrap_project(tmp_path)
    text = (tmp_path / ".openhands" / "intelligence.env.example").read_text()
    assert "keyless" in text.lower()
    assert "ydc-secret-value" not in text
    assert "YDC_API_KEY" not in text
    assert res.env_example_written is True
    assert not (tmp_path / ".openhands" / "mcp.json").exists()


def test_bootstrap_is_idempotent(tmp_path):
    from blackheart.intelligence.bootstrap import bootstrap_project

    bootstrap_project(tmp_path)
    second = bootstrap_project(tmp_path)
    assert second.env_example_written is False


def test_project_disable_requires_a_reason(tmp_path):
    from blackheart.intelligence.bootstrap import load_project_config

    cfg = tmp_path / ".openhands" / "intelligence.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"disable": {"github": "", "wikipedia": "no key policy"}}))
    loaded = load_project_config(tmp_path)
    assert "github" not in loaded["disable"]        # reasonless -> ignored
    assert loaded["disable"]["wikipedia"] == "no key policy"


def test_registry_respects_explicit_project_disable(tmp_path):
    from blackheart.intelligence.providers import ProviderRegistry

    cfg = tmp_path / ".openhands" / "intelligence.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"disable": {"github": "project policy"}}))
    reg = ProviderRegistry(project_root=str(tmp_path))
    assert "github" not in reg.names()
    assert reg.disabled["github"].startswith("project policy")


# --------------------------------------------------------------------------- #
# CLI integration (inherited capability + honest setup)
# --------------------------------------------------------------------------- #

def test_cli_providers_reports_keyless_availability(capsys):
    from blackheart.cli import main

    rc = main(["intel", "providers"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "github" in out and "nvd" in out and "wikipedia" in out
    assert "available" in out and "you.com" not in out.lower()


def test_cli_bootstrap_then_registry_inherits(tmp_path, capsys):
    from blackheart.cli import main
    from blackheart.intelligence.bootstrap import load_project_config

    rc = main(["intel", "bootstrap", "--root", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / ".openhands" / "intelligence.env.example").is_file()
    assert load_project_config(tmp_path) == {}


# --------------------------------------------------------------------------- #
# Novelty-workflow integration: live search populates the public-disclosure set
# --------------------------------------------------------------------------- #

class _StubResult:
    def __init__(self, ok, provider, sources, error=""):
        self.ok, self.provider, self.sources, self.error = ok, provider, sources, error


class _StubSource:
    def __init__(self, url, provider, title=""):
        self.url, self.provider, self.title = url, provider, title


def test_collect_disclosures_records_provenance_and_coverage():
    from blackheart.models import NoveltyReview
    from blackheart.novelty import collect_disclosures

    review = NoveltyReview(finding_id="F-1", target="t",
                           queries=["erc4626 inflation", "share inflation attack"])

    def search_fn(query, count):
        return _StubResult(True, "github", [
            _StubSource(f"https://a.test/{query[:4]}", "github", "A"),
            _StubSource(f"https://b.test/{query[:4]}", "github", "B"),
        ])

    collect_disclosures(review, search_fn)
    assert len(review.disclosures) == 4            # deduped by URL
    assert all(d.source == "github" for d in review.disclosures)
    assert review.databases_searched == ["github"]  # real coverage, not hand-written


def test_collect_disclosures_failed_provider_is_recorded_not_faked():
    from blackheart.models import NoveltyReview
    from blackheart.novelty import collect_disclosures

    review = NoveltyReview(finding_id="F-1", queries=["q1"])

    def search_fn(query, count):
        return _StubResult(False, "", [], error="rate_limited")

    collect_disclosures(review, search_fn)
    assert review.disclosures == []
    assert any("rate_limited" in lim for lim in review.search_limitations)
    assert review.databases_searched == []
    assert any("under-powered" in lim for lim in review.search_limitations)


def test_collect_disclosures_dedupes_across_queries():
    from blackheart.models import NoveltyReview
    from blackheart.novelty import collect_disclosures

    review = NoveltyReview(finding_id="F-1", queries=["q1", "q2"])

    def search_fn(query, count):
        return _StubResult(True, "wikipedia",
                           [_StubSource("https://same.test/x", "wikipedia", "X")])

    collect_disclosures(review, search_fn)
    assert len(review.disclosures) == 1


def test_collect_disclosures_search_exception_is_recorded():
    from blackheart.models import NoveltyReview
    from blackheart.novelty import collect_disclosures

    review = NoveltyReview(finding_id="F-1", queries=["q1"])

    def boom(query, count):
        raise RuntimeError("backend down")

    collect_disclosures(review, boom)
    assert any("backend down" in lim for lim in review.search_limitations)


def test_cli_novelty_search_uses_router_and_keeps_gate_meaning(tmp_path, monkeypatch):
    # End-to-end through the CLI: --search populates disclosures from providers,
    # then the novelty gate adjudicates. With no matching disclosure and a
    # single provider that returns two sources, coverage is still under-powered,
    # so the honest verdict is INSUFFICIENT_EVIDENCE -- never LIKELY_NEW.
    from blackheart.cli import main

    class _Routed:
        # Mirrors the real SearchRouter shape: sources live under .result.
        def __init__(self, result):
            self.ok, self.provider, self.result = result.ok, result.provider, result

    class _Router:
        def search(self, query, count=10, **kw):
            return _Routed(_StubResult(True, "github", [
                _StubSource("https://a.test/1", "github", "A"),
                _StubSource("https://a.test/2", "github", "B"),
            ]))

    import blackheart.intelligence.providers as p
    monkeypatch.setattr(p, "SearchRouter", lambda *a, **k: _Router())

    review = {
        "finding_id": "F-9", "target": "t",
        "vulnerability_class": "reentrancy",
        "root_cause": "missing nonReentrant on withdraw",
        "affected_component": "Vault",
        "queries": ["vault reentrancy withdraw"],
    }
    f = tmp_path / "review.json"
    f.write_text(json.dumps(review), encoding="utf-8")
    rc = main(["novelty", "--file", str(f), "--search"])
    assert rc == 1  # blocked: search too thin to claim novelty


def test_collect_disclosures_empty_provider_does_not_inflate_coverage():
    # A provider that answers 200 with zero sources is not coverage: it must not
    # appear in databases_searched, and the review must be flagged under-powered.
    from blackheart.models import NoveltyReview
    from blackheart.novelty import collect_disclosures

    review = NoveltyReview(finding_id="F-1", queries=["q1"])

    def search_fn(query, count):
        return _StubResult(True, "duckduckgo", [])

    collect_disclosures(review, search_fn)
    assert review.disclosures == []
    assert review.databases_searched == []
    assert any("under-powered" in lim for lim in review.search_limitations)
