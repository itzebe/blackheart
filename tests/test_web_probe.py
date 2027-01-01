"""The read-only web prober: it fires on a vulnerable fixture and not on the guarded twin."""

from datetime import datetime, timezone

import threading
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from blackheart.authz import AuthorizationError
from blackheart.models import AuthorizationRecord
from blackheart.web.probe import WebProbe


_VERIFIED_NOW = datetime.now(timezone.utc).isoformat()


def _record(base_url):
    return AuthorizationRecord(
        program="fixture", platform="local", target_url=base_url,
        scope_url=base_url + "/", checked_at=_VERIFIED_NOW,
        verified=True, evidence=["fixture"],
        program_active=True, safe_harbor=True, poc_required=True,
        nigerian_eligible=True, payout_feasible=True, zero_cost=True,
        assets={base_url: "AUTHORIZED"}, asset_classes={base_url: "AUTHORIZED"},
    )


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _q(self):
        return parse_qs(urlsplit(self.path).query).get("q", [""])[0]


class _Vulnerable(_Base):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", ""))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + self._q() + "</html>").encode())


class _Guarded(_Base):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + escape(self._q()) + "</html>").encode())


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.mark.parametrize("handler,expect", [(_Vulnerable, True), (_Guarded, False)])
def test_reflected_xss_and_cors(handler, expect):
    server, base = _serve(handler)
    try:
        results = WebProbe(_record(base), base, allow_private=True).probe_all()
        by_kind = {r.kind: r for r in results}
        assert by_kind["reflected-xss"].finding is expect
        assert by_kind["cors-credentials"].finding is expect
        assert by_kind["open-redirect"].finding is False
    finally:
        server.shutdown()


def test_out_of_scope_asset_is_refused_before_any_request():
    server, base = _serve(_Guarded)
    try:
        other = AuthorizationRecord(program="x", platform="y", target_url="https://a.example",
                                    scope_url="https://a.example/", assets={"https://a.example": "AUTHORIZED"},
                                    asset_classes={"https://a.example": "AUTHORIZED"})
        with pytest.raises(AuthorizationError):
            WebProbe(other, base, allow_private=True).reflected_xss()
    finally:
        server.shutdown()


def test_private_host_refused_without_allow_private():
    with pytest.raises(ValueError):
        WebProbe(_record("http://127.0.0.1:1"), "http://127.0.0.1:1").reflected_xss()


class _SqlError(_Base):
    def do_GET(self):
        q = self._q()
        body = ("You have an error in your SQL syntax near 'blk9c1f'"
                if "'" in q else "<html>ok</html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + body + "</html>").encode())


class _Rotating(_Base):
    """The same request answered two ways: a locale list that alternates per hit.

    No injection is possible here -- the body depends on the request *count*, not
    on the query -- but a probe that compares two different payloads sees a
    difference and would call it a predicate differential.
    """

    def do_GET(self):
        self.server.hits = getattr(self.server, "hits", 0) + 1
        body = ("<html><link rel='alternate' hreflang='da'><html>ok</html>"
                if self.server.hits % 2 else
                "<html><link rel='alternate' hreflang='sv'><html>ok</html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _FlakyDifferential(_Base):
    """Stable baseline, but the difference never reproduces (a per-request nonce)."""

    def do_GET(self):
        self.server.hits = getattr(self.server, "hits", 0) + 1
        nonce = "x" * self.server.hits
        body = f"<html>{nonce}</html>" if self.server.hits > 2 else "<html></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _BooleanSql(_Base):
    """A real boolean differential: only the false predicate changes the body."""

    def do_GET(self):
        q = self._q()
        body = "<html>zero rows</html>" if "'1'='2" in q else "<html>one row</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _Ssrf(_Base):
    def do_GET(self):
        q = self._q()
        body = "ami-id\ninstance-id\n" if "169.254.169.254" in q else "<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + body + "</html>").encode())


class _MetadataEcho(_Base):
    """The SpectroCoin shape: the page echoes its own query, and nothing else.

    A Next.js page writes the request into ``og:url`` and ``__NEXT_DATA__``, so the
    metadata URL appears in the body without any metadata being fetched.
    """

    def do_GET(self):
        q = self._q()
        body = (f'<meta property="og:url" content="{q}">'
                f'<script id="__NEXT_DATA__" type="application/json">'
                f'{{"query":{{"q":"{q}"}}}}</script>')
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _Linked(_Base):
    def do_GET(self):
        body = ('<html><a href="/page2">x</a>'
                '<form action="/search"><input name="q"></form></html>')
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


def test_sql_injection_and_ssrf_fire():
    server, base = _serve(_SqlError)
    try:
        r = {x.kind: x for x in WebProbe(_record(base), base, allow_private=True).probe_all()}
        assert r["sql-injection"].finding is True
    finally:
        server.shutdown()
    server, base = _serve(_Ssrf)
    try:
        r = {x.kind: x for x in WebProbe(_record(base), base, allow_private=True).probe_all()}
        assert r["ssrf"].finding is True
    finally:
        server.shutdown()


def test_sql_injection_needs_a_stable_baseline_and_a_reproducible_difference():
    """A page that answers the same request two ways cannot attribute a difference."""
    server, base = _serve(_Rotating)
    try:
        r = {x.kind: x for x in WebProbe(_record(base), base, allow_private=True).probe_all()}
        assert r["sql-injection"].finding is False
        assert "deterministic" in r["sql-injection"].detail
    finally:
        server.shutdown()
    # Stable baseline, but the difference does not reproduce: still not a finding.
    server, base = _serve(_FlakyDifferential)
    try:
        r = {x.kind: x for x in WebProbe(_record(base), base, allow_private=True).probe_all()}
        assert r["sql-injection"].finding is False
    finally:
        server.shutdown()
    # The guarded twin of the false positive: a real predicate differential fires.
    server, base = _serve(_BooleanSql)
    try:
        r = {x.kind: x for x in WebProbe(_record(base), base, allow_private=True).probe_all()}
        assert r["sql-injection"].finding is True
        assert "reproducibly" in r["sql-injection"].detail
    finally:
        server.shutdown()


def test_an_echoed_metadata_url_is_not_an_ssrf():
    """A page reflecting the probe must not be read as a fetched metadata document."""
    server, base = _serve(_MetadataEcho)
    try:
        r = WebProbe(_record(base), base, allow_private=True).ssrf()
        assert r.finding is False, r.detail
        assert "no metadata signature" in r.detail
    finally:
        server.shutdown()


class _WafBlockPage(_Base):
    """A mitigation that answers every request with its own page, echoing the URL.

    This is the shape measured on nbx.com on 2026-12-31: the boolean SQLi
    differential fetched two Cloudflare block pages that differed only in the URL
    they echoed, and the probe reported a SQL injection.
    """

    status = 403
    title = "Attention Required! | Cloudflare"

    def do_GET(self):
        payload = (f"<html><head><title>{self.title}</title></head>"
                   f"<body>error code: 1020<br>you requested: {self.path}</body></html>")
        self.send_response(self.status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(payload.encode())


class _WafChallenge200(_WafBlockPage):
    """The same refusal served with HTTP 200, as some WAFs do."""

    status = 200
    title = "Just a moment..."


@pytest.mark.parametrize("handler", [_WafBlockPage, _WafChallenge200])
def test_a_mitigation_page_is_never_a_sql_injection(handler):
    server, base = _serve(handler)
    try:
        results = WebProbe(_record(base), base, allow_private=True).probe_all(
            include=("sqli",))
        sqli = next(r for r in results if r.kind == "sql-injection")
        assert sqli.finding is False, sqli.detail
        assert sqli.blocked is True
        assert "proved nothing" in sqli.detail
    finally:
        server.shutdown()


@pytest.mark.parametrize("handler", [_WafBlockPage, _WafChallenge200])
def test_a_mitigation_page_is_never_a_reflected_xss_or_csrf_lead(handler):
    server, base = _serve(handler)
    try:
        probe = WebProbe(_record(base), base, allow_private=True)
        xss = probe.reflected_xss()
        assert xss.finding is False and xss.blocked is True
        csrf = probe.csrf_protection()
        assert [r.finding for r in csrf] == [False]
        assert csrf[0].blocked is True
    finally:
        server.shutdown()


def test_a_differential_on_error_pages_draws_no_conclusion():
    """Two different error pages are not a database response either."""

    class _Flaky(_Base):
        def do_GET(self):
            q = self._q()
            self.send_response(500 if "1'='1" in q else 502)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(("<html>upstream said " + q + "</html>").encode())

    server, base = _serve(_Flaky)
    try:
        sqli = WebProbe(_record(base), base, allow_private=True).sql_injection()
        assert sqli.finding is False
        assert "HTTP 500/502" in sqli.detail
    finally:
        server.shutdown()


def test_crawl_discovers_params_and_links():
    from blackheart.web.crawl import crawl

    server, base = _serve(_Linked)
    try:
        result = crawl(base, record=_record(base), allow_private=True)
        assert base in result.pages
        assert "q" in result.params.get(base, [])
        assert any(p.endswith("/page2") for p in result.pages)
    finally:
        server.shutdown()


def test_triage_refutes_clean_and_promotes_a_lead():
    from blackheart.web.probe import WebProbeResult
    from blackheart.web.triage import triage_web

    lead = WebProbeResult("sql-injection", "http://x", True, 200, True, "", "")
    clean = WebProbeResult("sql-injection", "http://x", True, 200, False, "", "")
    # A mechanism-only lead with no named victim is INFORMATIONAL, not a candidate.
    assert triage_web(lead).verdict == "INFORMATIONAL"
    assert triage_web(lead, victim_path="the database behind /search").verdict == "FINDING_CANDIDATE"
    assert triage_web(clean).verdict == "REFUTED"


def test_js_endpoints_extracts_api_paths():
    from blackheart.web.crawl import js_endpoints

    text = "fetch('/api/users'); axios.get('/v2/orders'); $.ajax({url: '/api/pay'});"
    found = js_endpoints(text)
    assert "/api/users" in found and "/v2/orders" in found and "/api/pay" in found


class _JsApp(_Base):
    def do_GET(self):
        body = "<html><script>fetch('/api/secret')</script></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


def test_crawl_finds_a_spa_api_endpoint():
    from blackheart.web.crawl import crawl

    server, base = _serve(_JsApp)
    try:
        result = crawl(base, record=_record(base), allow_private=True)
        assert any(p.endswith("/api/secret") for p in result.js_endpoints)
    finally:
        server.shutdown()


class _SsrfFetcher(_Base):
    def do_GET(self):
        import urllib.request
        from urllib.parse import parse_qs, urlsplit

        q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
        if q.startswith("http://127.0.0.1:"):
            try:
                urllib.request.urlopen(q, timeout=2).read()
            except Exception:  # noqa: BLE001
                pass
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html>ok</html>")


def test_ssrf_collaborator_detects_a_back_fetch():
    server, base = _serve(_SsrfFetcher)
    try:
        r = WebProbe(_record(base), base, allow_private=True).ssrf_collaborator()
        assert r.finding is True
    finally:
        server.shutdown()


class _NeedsCookie(_Base):
    def do_GET(self):
        if "session=abc" not in (self.headers.get("Cookie") or ""):
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<html>" + self._q() + "</html>").encode())


def test_auth_header_reaches_the_probe():
    server, base = _serve(_NeedsCookie)
    try:
        r = WebProbe(_record(base), base, allow_private=True,
                     headers={"Cookie": "session=abc"}).reflected_xss()
        assert r.status == 200 and r.finding is True
    finally:
        server.shutdown()


def test_local_and_remote_collaborator():
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from blackheart.web.collaborator import LocalCollaborator, RemoteCollaborator

    with LocalCollaborator() as collab:
        assert collab.url.startswith("http://127.0.0.1:")
        urllib.request.urlopen(collab.url, timeout=2).read()
        assert collab.hits

    class _Poll(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"hit")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _Poll)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        hit = RemoteCollaborator(f"http://127.0.0.1:{srv.server_port}/poll").poll()
        assert hit.available and hit.hits
    finally:
        srv.shutdown()


def test_js_runtime_uses_the_installed_browser():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from blackheart.web.js_runtime import capture_js_endpoints, chromium_ready

    if not chromium_ready()[0]:
        cap = capture_js_endpoints("http://127.0.0.1:1/")
        assert cap.available is False and "browser" in cap.detail.lower()
        return

    class _Js(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><script>fetch('/api/runtime-built')</script></html>")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _Js)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cap = capture_js_endpoints(f"http://127.0.0.1:{srv.server_port}/", timeout=25)
        # The invariant is "a capture either captures or says why", never a phantom
        # success: a browser that answers the probe and then cannot dump the page is
        # an honest gap, and demanding success made this test fail on runners whose
        # Chromium does exactly that.
        if cap.available:
            assert any("/api/runtime-built" in e for e in cap.endpoints)
        else:
            assert cap.detail and "browser" in cap.detail.lower()
    finally:
        srv.shutdown()


def test_the_chromium_command_carries_the_container_flags():
    """A CI runner has a small /dev/shm and no Chrome profile; both can stall it.

    The capture timed out on `main`, so the flags that avoid those two stalls are
    pinned here instead of being left to whatever a host happens to configure.
    """
    from blackheart.web.js_runtime import _chromium_command

    argv = _chromium_command("/usr/bin/chromium", "http://127.0.0.1:8080/", "/tmp/p")
    assert "--disable-dev-shm-usage" in argv
    assert "--user-data-dir=/tmp/p" in argv
    assert "--no-first-run" in argv
    assert "--dump-dom" in argv and argv[-1] == "http://127.0.0.1:8080/"


def test_the_chromium_fallback_gives_the_browser_a_startup_grace(monkeypatch):
    """The page budget must not also be the process budget.

    Startup and teardown sit outside ``--virtual-time-budget``; a subprocess
    timeout equal to the page budget killed a capture that was still working.
    """
    import blackheart.web.js_runtime as js_runtime

    try:
        import playwright  # noqa: F401
    except Exception:
        pass
    else:
        pytest.skip("playwright takes the other capture path")

    seen = {}

    class _Completed:
        stdout = b"<html></html>"

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["timeout"] = kwargs.get("timeout")
        return _Completed()

    monkeypatch.setattr(js_runtime, "chromium_ready", lambda browser=None: (True, browser or ""))
    monkeypatch.setattr(js_runtime.subprocess, "run", fake_run)
    capture = js_runtime.capture_js_endpoints(
        "http://127.0.0.1:9/", timeout=20, browser="/usr/bin/chromium"
    )
    assert capture.available is True
    assert seen["timeout"] == 30
    assert "--disable-dev-shm-usage" in seen["argv"]


def test_a_transient_browser_failure_is_retried_once(monkeypatch):
    """One retry separates a stalled launch from a browser that cannot capture."""
    import subprocess

    import blackheart.web.js_runtime as js_runtime

    try:
        import playwright  # noqa: F401
    except Exception:
        pass
    else:
        pytest.skip("playwright takes the other capture path")

    calls = {"n": 0}

    class _Completed:
        stdout = b"<html></html>"

    def fake_run(argv, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout"))
        return _Completed()

    monkeypatch.setattr(js_runtime, "chromium_ready", lambda browser=None: (True, browser or ""))
    monkeypatch.setattr(js_runtime.subprocess, "run", fake_run)
    capture = js_runtime.capture_js_endpoints(
        "http://127.0.0.1:9/", timeout=5, browser="/usr/bin/chromium"
    )
    assert capture.available is True
    assert calls["n"] == 2


class _Diff(_Base):
    def do_GET(self):
        body = "<html>benign</html>" if self._q() == "benign" else "<html>attack-marker</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


def test_impact_evidence_records_a_differential():
    from blackheart.web.impact import impact_evidence

    server, base = _serve(_Diff)
    try:
        probe = WebProbe(_record(base), base, allow_private=True)
        ev = impact_evidence(probe, "sql-injection", "benign", "attack")
        assert ev.differential is True
    finally:
        server.shutdown()


def test_triage_downgrades_on_a_missing_differential():
    from blackheart.web.probe import WebProbeResult
    from blackheart.web.triage import triage_web

    lead = WebProbeResult("sql-injection", "http://x", True, 200, True, "", "")
    assert triage_web(lead, victim_path="db").verdict == "FINDING_CANDIDATE"
    assert triage_web(lead, victim_path="db",
                      evidence={"differential": False}).verdict == "INFORMATIONAL"


def test_collaborator_server_is_self_hostable():
    import urllib.request

    from blackheart.web.collaborator import CollaboratorServer

    server = CollaboratorServer("127.0.0.1", 0).start()
    try:
        assert server.url.startswith("http://127.0.0.1:")
        urllib.request.urlopen(server.url, timeout=2).read()
        assert server.hits
        assert server.hits_since(0)
    finally:
        server.stop()


class _VictimState(_Base):
    value = b"<html>victim-original</html>"

    def do_GET(self):
        if self._q() == "attack":
            _VictimState.value = b"<html>victim-changed</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(_VictimState.value)


def test_victim_impact_detects_a_state_change():
    from blackheart.web.impact import victim_impact

    _VictimState.value = b"<html>victim-original</html>"
    server, base = _serve(_VictimState)
    try:
        probe = WebProbe(_record(base), base, allow_private=True)
        ev = victim_impact(probe, f"{base}?q=view", f"{base}?q=attack")
        assert ev.differential is True
    finally:
        server.shutdown()


def test_classify_change_names_the_kind():
    from blackheart.web.impact import changed_fields, classify_change

    assert classify_change(b"balance: 1", b"balance: 2") == "value:balance"
    assert classify_change(b"role: user", b"role: admin") == "privilege:role"
    assert classify_change(b"session: a", b"session: b") == "identity:session"
    assert classify_change(b"x", b"y") == "state"
    assert changed_fields(b'{"a": 1, "b": 2}', b'{"a": 9, "b": 2}') == ["a"]
    assert changed_fields(b"a=1\nb=2", b"a=1\nb=3") == ["b"]


def test_changed_fields_reaches_nested_json():
    from blackheart.web.impact import changed_fields, classify_change

    before = b'{"user": {"balance": 1, "name": "a"}, "role": "user"}'
    after = b'{"user": {"balance": 2, "name": "a"}, "role": "user"}'
    assert changed_fields(before, after) == ["user.balance"]
    assert classify_change(before, after) == "value:user.balance"
    assert changed_fields(b'{"items": [1, 2]}', b'{"items": [1, 3]}') == ["items.1"]
    assert changed_fields(b'{"xs": [{"v": 1}]}', b'{"xs": [{"v": 2}]}') == ["xs.0.v"]


def test_web_setup_verifies_an_explicit_browser(tmp_path):
    import json as _json
    import subprocess as _sp
    import sys as _sys

    browser = tmp_path / "chromium"
    browser.write_text("#!/bin/sh\n")
    browser.chmod(0o755)
    result = _sp.run([_sys.executable, "-m", "blackheart", "web-setup",
                      "--browser", str(browser), "--json"],
                     capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert _json.loads(result.stdout)["available"] is True


def test_ensure_browser_reports_availability():
    from blackheart.web.js_runtime import ensure_browser

    available, detail = ensure_browser()
    assert isinstance(available, bool)
    assert detail


def test_playwright_captures_the_actual_xhr():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    try:
        import playwright  # noqa: F401
    except Exception:
        return
    from blackheart.web.js_runtime import capture_js_endpoints

    class _App(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/api/"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<html><script>setTimeout(function(){fetch('/api/xhr')},20)</script></html>"
            )

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cap = capture_js_endpoints(f"http://127.0.0.1:{srv.server_port}/", timeout=30)
        assert cap.available is True
        assert any("/api/xhr" in e for e in cap.endpoints)
    finally:
        srv.shutdown()


class _Victim2(_Base):
    value = b"<html>balance: 1</html>"

    def do_GET(self):
        if self._q():
            _Victim2.value = b"<html>balance: 2</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(_Victim2.value)


def test_victim_impact_defaults_to_the_probe_surface():
    from blackheart.web.impact import victim_impact

    _Victim2.value = b"<html>balance: 1</html>"
    server, base = _serve(_Victim2)
    try:
        probe = WebProbe(_record(base), base, "q", allow_private=True)
        ev = victim_impact(probe)
        assert ev.differential is True and ev.kind.startswith("victim-")
    finally:
        server.shutdown()


# --- the request-echo rule, one fixture per family -------------------------
# Every detector below once matched bytes it had sent. Each case is a page that
# reflects the request and nothing else, and must be REFUTED.


class _ScriptJsonEcho(_Base):
    """The payload is echoed verbatim inside a <script> JSON block."""

    def do_GET(self):
        q = self._q()
        body = ('<html><script id="state" type="application/json">'
                f'{{"q":"{q}"}}</script><p>ok</p></html>')
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())


class _JsonEcho(_Base):
    """The payload is echoed into a JSON response: data, never markup."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(('{"q":"' + self._q() + '"}').encode())


class _RedirectOnSite(_Base):
    """A same-origin redirect that carries the target in its query string."""

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "/login?next=" + self._q())
        self.end_headers()


class _RedirectOffSite(_Base):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", self._q())
        self.end_headers()


class _HostEcho(_Base):
    """Reflects the forged Host, but the answer is not shared-cacheable."""

    def do_GET(self):
        host = self.headers.get("Host", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(f"<html><link rel=canonical href=https://{host}/></html>".encode())


class _HostEchoCacheable(_HostEcho):
    def do_GET(self):
        host = self.headers.get("Host", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Cache-Control", "public, max-age=600")
        self.end_headers()
        self.wfile.write(f"<html><link rel=canonical href=https://{host}/></html>".encode())


class _TokenlessForm(_Base):
    """A POST form with no token, on a page that sets no session cookie."""

    def do_GET(self):
        body = '<html><form method="post" action="/subscribe"><input name="email"></form></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())


class _SessionForm(_TokenlessForm):
    def do_GET(self):
        body = '<html><form method="post" action="/account"><input name="email"></form></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(body.encode())


def _probe(handler, method, **kw):
    server, base = _serve(handler)
    try:
        return getattr(WebProbe(_record(base), base, allow_private=True), method)(**kw)
    finally:
        server.shutdown()


def test_the_payload_inside_a_script_block_is_not_executable():
    r = _probe(_ScriptJsonEcho, "reflected_xss")
    assert r.finding is False, r.detail
    assert "script block" in r.detail


def test_the_payload_in_a_json_response_is_data():
    r = _probe(_JsonEcho, "reflected_xss")
    assert r.finding is False, r.detail
    assert "data, not markup" in r.detail


def test_a_same_origin_location_carrying_the_target_is_not_an_open_redirect():
    r = _probe(_RedirectOnSite, "open_redirect")
    assert r.finding is False, r.detail
    assert "same-origin" in r.detail


def test_a_location_that_names_the_attacker_host_is_an_open_redirect():
    r = _probe(_RedirectOffSite, "open_redirect")
    assert r.finding is True, r.detail


def test_a_reflected_host_without_a_shared_cache_is_a_lead_not_a_finding():
    r = _probe(_HostEcho, "host_header_injection")
    assert r.finding is False, r.detail
    assert "not shared-cacheable" in r.detail


def test_a_reflected_host_on_a_cacheable_response_is_a_finding():
    r = _probe(_HostEchoCacheable, "host_header_injection")
    assert r.finding is True, r.detail


def test_a_tokenless_form_without_a_session_is_not_csrf():
    r = _probe(_TokenlessForm, "csrf_protection")[0]
    assert r.finding is False, r.detail
    assert "no session cookie" in r.detail


def test_a_tokenless_form_with_a_session_is_csrf():
    r = _probe(_SessionForm, "csrf_protection")[0]
    assert r.finding is True, r.detail


def test_the_boolean_differential_ignores_a_reflected_payload():
    """Two arms of a reflecting page differ only by the payload they echo."""
    r = _probe(_Vulnerable, "sql_injection")
    assert r.finding is False, r.detail
    assert "reflected payload" in r.detail


def test_a_refused_probe_is_blocked_and_never_refuted():
    """A mitigation answers every request, so the probe proved nothing.

    Measured on spectrocoin.com on 2026-12-31: the WAF answered every probe and
    the triage rendered eight REFUTED verdicts over requests that never reached
    the application. A refusal is not a negative.
    """
    from blackheart.web.triage import exit_status, triage_web

    server, base = _serve(_WafBlockPage)
    try:
        results = WebProbe(_record(base), base, allow_private=True).probe_all(
            include=("sqli",))
        sqli = next(r for r in results if r.kind == "sql-injection")
        assert sqli.blocked is True
        verdict = triage_web(sqli)
        assert verdict.verdict == "BLOCKED"
        assert verdict.verdict != "REFUTED"
        assert "proved nothing" in verdict.questions["evidence"]
        # Nothing concluded, so the run is inconclusive rather than clean.
        assert exit_status(results) == 2
    finally:
        server.shutdown()


def test_a_clean_probe_still_refutes_and_exits_zero():
    """The guarded twin of the blocked case: a real answer is a real negative."""
    from blackheart.web.triage import exit_status, triage_web

    server, base = _serve(_Guarded)
    try:
        results = WebProbe(_record(base), base, allow_private=True).probe_all(
            include=("sqli",))
        sqli = next(r for r in results if r.kind == "sql-injection")
        assert sqli.blocked is False
        assert triage_web(sqli).verdict == "REFUTED"
        assert exit_status(results) == 0
    finally:
        server.shutdown()
