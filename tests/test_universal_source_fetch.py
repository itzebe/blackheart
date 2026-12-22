"""Acceptance bar for the universal verified-source fetcher.

Every test injects a fake transport, so no network is touched. The tests pin the
honesty rules: the first source with real files wins; every source missing is a
``not_verified`` gap; an unreachable source is ``error`` (never "not verified
anywhere"); and the Etherscan ``SourceCode`` decoder handles both a single file
and the double-braced standard-JSON form.
"""

import json

from blackheart.source_fetch import UniversalSourceClient, _etherscan_files, explorer_for
from blackheart.verified_source import _default_source_client
from blackheart.watch.fetch import ErrorKind, FetchResult

ADDR = "0x00000000000000000000000000000000000000aa"
CHAIN = 8453  # Base


def _result(url, *, ok=True, status=200, body=None, error=""):
    payload = b"" if body is None else json.dumps(body).encode("utf-8")
    if ok:
        kind = ErrorKind.OK
    elif status in (401, 403):
        kind = ErrorKind.BLOCKED
    elif status == 429:
        kind = ErrorKind.RATE_LIMITED
    else:
        kind = ErrorKind.HTTP
    return FetchResult(url=url, ok=ok, status=status, body=payload, error=error,
                       error_kind=kind)


class FakeFetcher:
    """Route a URL to a canned response by substring; default is a 404 miss."""

    def __init__(self, routes):
        self.routes = routes

    def fetch(self, url, *, accept="", **_):
        for substring, result in self.routes:
            if substring in url:
                return result
        return _result(url, ok=False, status=404, error="not found")


def _sourcify_hit():
    return _result("sourcify", body={
        "match": "exact_match",
        "sources": {"src/A.sol": {"content": "contract A {}"}},
        "compilation": {"compiler": "solc", "compilerVersion": "0.8.20+commit"},
    })


def _blockscout_hit():
    return _result("blockscout", body={
        "is_verified": True,
        "name": "Pool",
        "source_code": "contract Pool {}",
        "additional_sources": [
            {"file_path": "lib/X.sol", "source_code": "library X {}"},
        ],
        "compiler_version": "v0.8.20+commit",
        "optimization_enabled": True,
        "optimization_runs": 200,
        "evm_version": "paris",
    })


def _etherscan_multi_hit():
    standard = json.dumps({
        "language": "Solidity",
        "sources": {"src/A.sol": {"content": "contract A {}"},
                    "src/B.sol": {"content": "contract B {}"}},
    })
    return _result("etherscan", body={
        "status": "1", "message": "OK",
        "result": [{"SourceCode": "{" + standard + "}", "ContractName": "A",
                    "CompilerVersion": "v0.8.20+commit", "OptimizationUsed": "1",
                    "Runs": "200", "EVMVersion": "paris"}],
    })


def test_sourcify_hit_wins():
    client = UniversalSourceClient(fetcher=FakeFetcher([("sourcify.dev", _sourcify_hit())]))
    bundle = client.fetch(CHAIN, ADDR)
    assert bundle.ok and bundle.status == "verified"
    assert bundle.files == {"src/A.sol": "contract A {}"}


def test_falls_back_to_blockscout_when_sourcify_misses():
    routes = [
        ("sourcify.dev", _result("sourcify", ok=False, status=404, error="HTTP 404")),
        ("blockscout.com", _blockscout_hit()),
    ]
    bundle = UniversalSourceClient(fetcher=FakeFetcher(routes)).fetch(CHAIN, ADDR)
    assert bundle.ok and bundle.match == "blockscout"
    assert bundle.files["Pool.sol"] == "contract Pool {}"
    assert bundle.files["lib/X.sol"] == "library X {}"
    assert bundle.optimizer is True and bundle.optimizer_runs == 200


def test_falls_back_to_etherscan_multifile_with_key():
    routes = [
        ("sourcify.dev", _result("s", ok=False, status=404)),
        ("blockscout.com", _result("b", body={"is_verified": False})),
        ("api.etherscan.io", _etherscan_multi_hit()),
    ]
    client = UniversalSourceClient(fetcher=FakeFetcher(routes), api_key="KEY")
    bundle = client.fetch(CHAIN, ADDR)
    assert bundle.ok and bundle.match == "etherscan"
    assert set(bundle.files) == {"src/A.sol", "src/B.sol"}


def test_all_sources_miss_is_not_verified():
    routes = [
        ("sourcify.dev", _result("s", ok=False, status=404)),
        ("blockscout.com", _result("b", body={"is_verified": False})),
        ("api.etherscan.io", _result("e", body={
            "status": "0", "message": "NOTOK",
            "result": "Contract source code not verified"})),
    ]
    bundle = UniversalSourceClient(fetcher=FakeFetcher(routes), api_key="KEY").fetch(CHAIN, ADDR)
    assert bundle.status == "not_verified" and not bundle.ok


def test_unreachable_source_is_error_not_not_verified():
    routes = [
        ("sourcify.dev", _result("s", ok=False, status=500, error="HTTP 500")),
        ("blockscout.com", _result("b", body={"is_verified": False})),
    ]
    bundle = UniversalSourceClient(fetcher=FakeFetcher(routes), api_key="").fetch(CHAIN, ADDR)
    assert bundle.status == "error"  # Sourcify was unreachable -> cannot claim "not verified"


def test_blocked_blockscout_is_a_note_not_an_error():
    # Cloudflare 403 from Blockscout must not turn "not on Sourcify" into a hard error.
    routes = [
        ("sourcify.dev", _result("s", ok=False, status=404)),
        ("blockscout.com", _result("b", ok=False, status=403, error="HTTP 403")),
    ]
    bundle = UniversalSourceClient(fetcher=FakeFetcher(routes), api_key="").fetch(CHAIN, ADDR)
    assert bundle.status == "not_verified"
    assert "blockscout" in bundle.error


def test_no_key_skips_etherscan():
    routes = [
        ("sourcify.dev", _result("s", ok=False, status=404)),
        ("blockscout.com", _result("b", body={"is_verified": False})),
    ]
    bundle = UniversalSourceClient(fetcher=FakeFetcher(routes), api_key="").fetch(CHAIN, ADDR)
    assert bundle.status == "not_verified"


def test_etherscan_files_single_and_multifile():
    assert _etherscan_files("pragma solidity ^0.8.0; contract A {}", "A") == {
        "A.sol": "pragma solidity ^0.8.0; contract A {}"}
    standard = json.dumps({"sources": {"x/Y.sol": {"content": "contract Y {}"}}})
    assert _etherscan_files("{" + standard + "}", "Y") == {"x/Y.sol": "contract Y {}"}


def test_unknown_chain_still_served_by_sourcify():
    assert explorer_for(999999) is None
    client = UniversalSourceClient(fetcher=FakeFetcher([("sourcify.dev", _sourcify_hit())]))
    assert client.fetch(999999, ADDR).ok


def test_attest_default_is_universal():
    assert isinstance(_default_source_client(), UniversalSourceClient)
