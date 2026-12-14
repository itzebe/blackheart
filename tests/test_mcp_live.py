"""The three MCP authorization classes, validated over real HTTP.

The models were breakable but nothing proved the same shape occurs in a server
that speaks the protocol. The fixture here is a real loopback server with each
boundary independently vulnerable or guarded, and the probes drive the actual
OAuth code exchange and JSON-RPC tools/call.
"""

from __future__ import annotations

from blackheart.mcp.live_fixture import (
    ALL_WEAKNESSES,
    AUDIENCE,
    CONSENT,
    SCOPE,
    demonstrate,
    probe_audience,
    probe_consent,
    probe_scope,
    run_suite,
    FixtureServer,
)


def test_the_vulnerable_fixture_crosses_all_three_boundaries():
    result = run_suite(ALL_WEAKNESSES)
    assert set(result["classes_found"]) == {
        "mcp-token-audience", "mcp-consent-bypass", "mcp-scope-overreach"}
    assert len(result["findings"]) == 3


def test_the_guarded_fixture_crosses_none():
    result = run_suite(())
    assert result["findings"] == [], result["findings"]


def test_each_boundary_is_independently_required():
    """Weakening one boundary must not trip the other two probes."""
    pairs = ((AUDIENCE, probe_audience, "mcp-token-audience"),
             (CONSENT, probe_consent, "mcp-consent-bypass"),
             (SCOPE, probe_scope, "mcp-scope-overreach"))
    for weakness, probe, class_id in pairs:
        with FixtureServer({weakness}) as server:
            finding = probe(server.url)
            assert finding is not None and finding.class_id == class_id
        with FixtureServer(ALL_WEAKNESSES - {weakness}) as server:
            assert probe(server.url) is None, class_id


def test_the_guarded_server_rejects_with_a_reason_not_a_silent_pass():
    with FixtureServer(()) as server:
        token = _token(server.url, tenant="alpha", scope="read", client="app")
        from blackheart.mcp.live_fixture import _call_tool

        status, body = _call_tool(server.url, token, "read_data", "beta")
        assert status == 403
        assert "audience" in body["error"]["message"]
        status, body = _call_tool(server.url, token, "write_data", "alpha")
        assert status == 403
        assert "scope" in body["error"]["message"]


def test_the_demonstration_needs_both_halves():
    result = demonstrate()
    assert result["ok"] is True
    assert len(result["vulnerable"]["classes_found"]) == 3
    assert result["guarded"]["findings"] == []


def test_the_cli_reports_the_demonstration(capsys):
    from blackheart.cli import main

    assert main(["mcp", "fixture"]) == 0
    out = capsys.readouterr().out
    assert "mcp-token-audience" in out
    assert "guarded fixture" in out


def _token(base: str, *, tenant: str, scope: str, client: str) -> str:
    from blackheart.mcp.live_fixture import _exchange, _get_code

    return _exchange(base, _get_code(base, tenant, scope, client), client)
