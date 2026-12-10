"""Every outbound live path paces through the shared noise governor.

The governor is the enforcement of the "no DoS" rule: it paces per host, so a
watch cycle over many hosts or an MCP probe cannot hammer one. These tests pin
that the MCP request, the watchtower fetcher and the watch discovery fetch all
route through ``blackheart.noise.paced``. Without the env profile the pacer is a
no-op, so the tests install a fake to prove the call happens.
"""

from __future__ import annotations

import importlib
from contextlib import contextmanager


def _fake_paced(seen: list):
    @contextmanager
    def paced(host):
        seen.append(host)
        yield None

    return paced


def test_the_mcp_request_is_paced(monkeypatch):
    study = importlib.import_module("blackheart.mcp.study")

    seen: list = []
    monkeypatch.setattr(study, "paced", _fake_paced(seen))

    class Resp:
        status = 200
        headers = {}

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Opener:
        def open(self, req, timeout=None):
            return Resp()

    monkeypatch.setattr(study, "_OPENER", Opener())
    status, _headers, raw = study._request("https://mcp.example/tools")
    assert status == 200 and raw == b"{}"
    assert seen == ["mcp.example"]


def test_the_watchtower_fetcher_is_paced(monkeypatch):
    fetch = importlib.import_module("blackheart.watch.fetch")

    seen: list = []
    monkeypatch.setattr(fetch, "paced", _fake_paced(seen))

    body = b"<html><head><title>t</title></head><body>hi</body></html>"

    class Resp:
        status = 200
        headers = {}

        def geturl(self):
            return "https://example.test/"

        def read(self, n):
            return body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(fetch.urllib.request, "urlopen",
                        lambda req, timeout=None: Resp())
    result = fetch.HttpFetcher(sleep=lambda _s: None).fetch("https://example.test/")
    assert result.ok
    assert seen == ["example.test"]


def test_the_watch_discovery_is_paced(monkeypatch):
    discover = importlib.import_module("blackheart.watch.discover")

    seen: list = []
    monkeypatch.setattr(discover, "paced", _fake_paced(seen))

    class Resp:
        def read(self, n):
            return b'{"data": []}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(discover.urllib.request, "urlopen",
                        lambda req, timeout=None: Resp())
    text = discover._http_text("https://api.llama.fi/protocols", timeout=5)
    assert "data" in text
    assert seen == ["api.llama.fi"]
