"""Tests for the universal RPC resolver.

The resolver exists so no fork test silently depends on one hardcoded endpoint,
and so a free public endpoint is *usable* -- not merely answering ``eth_chainId``.
The properties that matter, and are asserted here with no network:

  * the operator's explicit value always wins and is never replaced;
  * only an endpoint that served a read is returned -- a dead one, and one that
    answers the chain id but refuses state, are both rejected;
  * a proven endpoint is remembered while its cache entry is fresh, and a stale
    one is not trusted;
  * the resolution order is explicit -> cache -> curated public -> registry ->
    keyless search;
  * candidates are probed in parallel but the result follows preference order;
  * when nothing answers, the result is honest (``ok=False``, a reason, a trail).
"""

from __future__ import annotations

import json

import pytest

import blackheart.rpc as rpc


@pytest.fixture(autouse=True)
def _cache_in_tmp(tmp_path, monkeypatch):
    """Never let a test read or write the operator's real cache."""
    monkeypatch.setenv(rpc.CACHE_ENV, str(tmp_path / "rpc-cache.json"))
    monkeypatch.delenv(rpc.CACHE_TTL_ENV, raising=False)


def _fake_probe(live: dict[str, int], *, default_ok: bool = False):
    """A probe stub with the resolver's 4-tuple contract."""

    def probe(url: str, *, timeout: int = 15, deep: bool = True):
        if url in live:
            return True, live[url], "", 100
        return default_ok, 0, f"{url}: refused", 0

    return probe


def test_a_head_only_endpoint_is_not_a_fork_endpoint(monkeypatch):
    """A provider can serve ``latest`` and refuse history -- the fork must know.

    allnodes answers the head happily and then returns
    ``Archive requests require a personal token`` for a pinned block, so anvil
    forked from it dies with "did not become ready" and no visible cause. A probe
    asked for archive state must therefore *read the block*, not assume the head
    implies it.
    """
    from blackheart.deployed import RpcUnavailable

    class _HeadOnlyClient:
        def __init__(self, url, timeout=15):
            self.url = url

        def call(self, method, params):
            if method == "eth_chainId":
                return "0x1"
            if method == "eth_blockNumber":
                return hex(26_698_489)
            if method == "eth_getBlockByNumber":
                if params[0] == "latest":
                    return {"number": hex(26_698_489), "hash": "0x" + "11" * 32}
                raise RpcUnavailable("HTTP error 403: Archive requests require a personal token")
            if method == "eth_getBalance":
                if params[1] == "latest":
                    return "0x0"
                raise RpcUnavailable("HTTP error 403: Archive requests require a personal token")
            raise RpcUnavailable(f"unexpected {method}")

    monkeypatch.setattr("blackheart.deployed.ChainClient", _HeadOnlyClient)
    ok, cid, err, block = rpc.probe_rpc("https://head.only", at_block=26_622_158)
    assert ok is False
    assert cid == 1
    assert "no archive state at block 26622158" in err
    assert "Archive requests require a personal token" in err
    # The same endpoint is a perfectly good *head* endpoint.
    ok, cid, err, block = rpc.probe_rpc("https://head.only")
    assert ok is True and block == 26_698_489


def test_resolution_for_a_pinned_block_asks_the_probe_for_archive_state(monkeypatch):
    """``at_block`` reaches every probe, so a fork cannot pick a head-only node."""
    seen: list[dict] = []

    def probe(url: str, *, timeout: int = 15, deep: bool = True, at_block=None):
        seen.append({"url": url, "at_block": at_block})
        if at_block == 26_622_158:
            return False, 1, "no archive state at block 26622158", 0
        return True, 1, "", 26_698_489

    monkeypatch.setattr(rpc, "probe_rpc", probe)
    monkeypatch.setattr(rpc, "_probe_parallel",
                        lambda urls, timeout, deep, at_block=None: [
                            (u, *probe(u, at_block=at_block)) for u in urls])
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc("mainnet", use_cache=False, use_search=False,
                          use_registry=False, at_block=26_622_158)
    assert res.ok is False
    assert seen and all(entry["at_block"] == 26_622_158 for entry in seen)
    # The per-endpoint reason is carried on the trail, so an operator can see why.
    assert any("no archive state" in (entry.get("error") or "") for entry in res.tried)


def _no_registry(monkeypatch):
    import blackheart.intelligence.discover as disc

    monkeypatch.setattr(disc, "_registry_rpc_urls", lambda chain, timeout=15: [])
    monkeypatch.setattr(disc, "discover_rpc_endpoints", lambda chain, **k: _Empty())


class _Empty:
    verified: list = []
    candidates: list = []


def test_explicit_override_wins_and_is_used_verbatim(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://mine": 1}))
    res = rpc.resolve_rpc("mainnet", explicit="http://mine")
    assert res.ok and res.url == "http://mine"
    assert res.source == "explicit" and res.chain_id == 1
    assert res.block_number == 100
    # No other source is consulted once the operator's choice answers.
    assert [t["source"] for t in res.tried] == ["explicit"]


def test_env_var_is_the_explicit_override(monkeypatch):
    monkeypatch.setenv(rpc.ENV_VAR, "http://from-env")
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://from-env": 1}))
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.url == "http://from-env" and res.source == "explicit"


def test_explicit_that_does_not_answer_is_reported_not_replaced(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({}))
    res = rpc.resolve_rpc("mainnet", explicit="http://dead")
    assert res.ok is False and res.url == ""
    assert "did not answer" in res.error
    # It did not fall through to another endpoint behind the operator's back.
    assert len(res.tried) == 1


def test_a_free_public_endpoint_is_preferred_over_the_registry(monkeypatch):
    """The curated pool is probed first: a registry entry can be state-less."""
    monkeypatch.setattr(rpc, "probe_rpc",
                        _fake_probe({"https://public.example": 1, "http://reg": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("https://public.example",))
    import blackheart.intelligence.discover as disc

    monkeypatch.setattr(disc, "_registry_rpc_urls",
                        lambda chain, timeout=15: ["http://reg"])
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.source == "public" and res.url == "https://public.example"


def test_registry_is_used_when_no_public_endpoint_answers(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://reg": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://dead-public",))
    import blackheart.intelligence.discover as disc

    monkeypatch.setattr(disc, "_registry_rpc_urls",
                        lambda chain, timeout=15: ["http://reg"])

    def _no_search(*a, **k):
        raise AssertionError("keyless search must not run when the registry answers")

    monkeypatch.setattr(disc, "discover_rpc_endpoints", _no_search)
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.source == "registry" and res.url == "http://reg"


def test_keyless_search_is_used_when_public_and_registry_are_empty(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ())
    import blackheart.intelligence.discover as disc

    monkeypatch.setattr(disc, "_registry_rpc_urls", lambda chain, timeout=15: [])

    class _Found:
        verified = [{"url": "http://you", "chain_id": 1}]
        candidates: list = []

    monkeypatch.setattr(disc, "discover_rpc_endpoints",
                        lambda chain, **k: _Found())
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.source == "keyless-search" and res.url == "http://you"


def test_no_endpoint_answering_is_an_honest_failure(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://dead-public",))
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc("mainnet")
    assert res.ok is False and res.url == ""
    assert res.error
    assert res.tried, "a failure must still carry the trail of what was tried"


def test_wrong_chain_id_is_not_accepted(monkeypatch):
    # A live endpoint on the wrong chain is not a mainnet endpoint.
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://reg": 137}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ())
    import blackheart.intelligence.discover as disc

    monkeypatch.setattr(disc, "_registry_rpc_urls",
                        lambda chain, timeout=15: ["http://reg"])
    monkeypatch.setattr(disc, "discover_rpc_endpoints", lambda chain, **k: _Empty())
    res = rpc.resolve_rpc("mainnet", expect_chain_id=1)
    assert res.ok is False


def test_a_proven_endpoint_is_cached_and_reused(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://public": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://public",))
    _no_registry(monkeypatch)
    first = rpc.resolve_rpc("mainnet")
    assert first.ok and first.source == "public"
    second = rpc.resolve_rpc("mainnet")
    assert second.ok and second.source == "cache" and second.url == "http://public"


def test_a_stale_cache_entry_is_not_trusted(monkeypatch, tmp_path):
    cache = tmp_path / "rpc-cache.json"
    cache.write_text(json.dumps({"1": {"url": "http://stale", "chain_id": 1,
                                       "saved_at": 0}}), encoding="utf-8")
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://fresh": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://fresh",))
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.url == "http://fresh"


def test_a_cached_endpoint_that_stopped_answering_falls_through(monkeypatch):
    import time

    rpc._write_cache(1, "http://gone", 1, 1)
    assert rpc._read_cache(1)
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://fresh": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://fresh",))
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc("mainnet")
    assert res.ok and res.url == "http://fresh"
    assert [t["source"] for t in res.tried] == ["cache", "public"]
    assert time.time() - json.loads(
        (rpc._cache_path()).read_text())["1"]["saved_at"] < 60


def test_zero_ttl_disables_the_cache(monkeypatch):
    monkeypatch.setenv(rpc.CACHE_TTL_ENV, "0")
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://public": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://public",))
    _no_registry(monkeypatch)
    rpc.resolve_rpc("mainnet")
    assert not rpc._cache_path().exists()


def test_candidates_are_probed_in_parallel_and_ordered_by_preference(monkeypatch):
    """A fast later candidate must not beat an earlier one that also works."""
    import time

    def probe(url: str, *, timeout: int = 15, deep: bool = True):
        if url == "http://first":
            time.sleep(0.05)
            return True, 1, "", 5
        if url == "http://second":
            return True, 1, "", 6
        return False, 0, "refused", 0

    monkeypatch.setattr(rpc, "probe_rpc", probe)
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://first", "http://second"))
    _no_registry(monkeypatch)
    started = time.time()
    res = rpc.resolve_rpc("mainnet", use_cache=False)
    assert res.ok and res.url == "http://first"
    # Both probes ran concurrently: the slow first one did not serialise a wait.
    assert time.time() - started < 0.5


def test_a_state_less_endpoint_is_rejected_by_the_deep_probe(monkeypatch):
    """Chain id alone is not health: the node that broke deployment reads."""
    from blackheart.deployed import ChainClient, RpcUnavailable

    def call(self, method, params):
        if method == "eth_chainId":
            return "0x1"
        raise RpcUnavailable("cannot fulfil request")

    monkeypatch.setattr(ChainClient, "call", call)
    ok, cid, err, block = rpc.probe_rpc("http://chain-id-only")
    assert ok is False and cid == 1 and "eth_blockNumber refused" in err


def test_the_shallow_probe_accepts_a_chain_id_only_node(monkeypatch):
    from blackheart.deployed import ChainClient

    monkeypatch.setattr(ChainClient, "call", lambda self, m, p: "0x1")
    ok, cid, err, block = rpc.probe_rpc("http://chain-id-only", deep=False)
    assert ok and cid == 1 and err == "" and block == 0


def test_probe_rpc_parses_hex_and_decimal_and_never_raises(monkeypatch):
    from blackheart.deployed import ChainClient

    monkeypatch.setattr(ChainClient, "call", lambda self, m, p: "0x1")
    ok, cid, err, _ = rpc.probe_rpc("http://x", deep=False)
    assert ok and cid == 1 and err == ""

    monkeypatch.setattr(ChainClient, "call", lambda self, m, p: "1")
    ok, cid, err, _ = rpc.probe_rpc("http://x", deep=False)
    assert ok and cid == 1 and err == ""


def test_probe_rpc_unparseable_id_is_a_failure(monkeypatch):
    from blackheart.deployed import ChainClient

    monkeypatch.setattr(ChainClient, "call", lambda self, m, p: "not-a-number")
    ok, cid, err, _ = rpc.probe_rpc("http://x", deep=False)
    assert ok is False and "unparseable" in err


def test_probe_chain_reports_every_candidate(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc",
                        _fake_probe({"http://good": 1, "http://wrong": 10}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://good", "http://wrong"))
    _no_registry(monkeypatch)
    entries = rpc.probe_chain("mainnet")
    assert [e["matches"] for e in entries] == [True, False]
    assert entries[1]["chain_id"] == 10 and entries[1]["error"] == ""


def test_resolve_mainnet_rpc_returns_empty_string_when_unavailable(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({}))
    monkeypatch.delenv(rpc.ENV_VAR, raising=False)
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ())
    _no_registry(monkeypatch)
    assert rpc.resolve_mainnet_rpc() == ""


def test_numeric_chain_never_returns_another_chain(monkeypatch):
    """A request for chain 1135 must not be satisfied by a mainnet endpoint."""
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://eth": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1135, ("http://eth",))
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc(1135, use_search=False)
    assert res.ok is False and res.url == ""
    assert "no endpoint" in res.error


def test_numeric_chain_accepts_the_matching_chain(monkeypatch):
    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://lisk": 1135}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1135, ("http://lisk",))
    _no_registry(monkeypatch)
    res = rpc.resolve_rpc(1135, use_search=False)
    assert res.ok and res.url == "http://lisk" and res.chain_id == 1135


def test_chain_names_resolve_to_ids():
    assert rpc.chain_id_for("mainnet") == 1
    assert rpc.chain_id_for("Arbitrum") == 42161
    assert rpc.chain_id_for("8453") == 8453
    assert rpc.chain_id_for("nope") == 0


def test_the_curated_pool_is_keyless_https():
    for chain, endpoints in rpc.PUBLIC_ENDPOINTS.items():
        assert isinstance(chain, int) and endpoints
        for url in endpoints:
            assert url.startswith("https://"), url
            assert "$" not in url and "API_KEY" not in url, url


def test_the_rpc_command_reports_the_resolved_endpoint(monkeypatch, capsys):
    from blackheart.cli import main

    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({"http://public": 1}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://public",))
    _no_registry(monkeypatch)
    assert main(["rpc", "--chain", "mainnet"]) == 0
    out = capsys.readouterr().out
    assert "http://public" in out and "usable" in out


def test_the_rpc_command_exits_2_when_nothing_is_usable(monkeypatch, capsys):
    from blackheart.cli import main

    monkeypatch.setattr(rpc, "probe_rpc", _fake_probe({}))
    monkeypatch.setitem(rpc.PUBLIC_ENDPOINTS, 1, ("http://dead",))
    _no_registry(monkeypatch)
    assert main(["rpc", "--chain", "mainnet"]) == 2
    assert "unresolved" in capsys.readouterr().out
