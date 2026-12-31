"""Acceptance bar for the universal reachability engine (``blackheart.reachability``).

One vocabulary, one reverse-reachability algorithm, projected onto every language
the ingest layer supports. The same shape -- an entry point calling an internal
function, plus a copy in a client/test tree -- must classify REMOTE in the first
case and CLIENT_SDK in the second, in Go, Java, C#, PHP, Rust, Vyper and Solidity.
A path alone never proves REMOTE (it is UNKNOWN); and a flag whose function the
surface cannot locate is UNKNOWN, never a silent REMOTE.
"""

from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from blackheart.reachability import (
    BOUNDED,
    CLIENT_SDK,
    DB_INTERNAL,
    NO_ENTRY,
    REACHABILITY_RANK as RANK,
    REMOTE,
    UNKNOWN,
    Callable,
    ReachGraph,
    annotate_flags,
    callables_from_csharp,
    callables_from_contract_surface,
    callables_from_go,
    callables_from_java,
    callables_from_php,
    callables_from_rust,
    callables_from_vyper,
    classify,
    classify_path,
)

ALLOWED = {REMOTE, CLIENT_SDK, DB_INTERNAL, BOUNDED, NO_ENTRY, UNKNOWN}


# --------------------------------------------------------------------------- engine

def test_reverse_reachability_separates_remote_from_unreachable():
    graph = ReachGraph([
        Callable("handle", path="rpc/s.go", body="decode(r)", calls=("decode",), is_entry=True),
        Callable("decode", path="wire/d.go", body="make([]byte, n)"),
        Callable("dead", path="wire/dead.go", body="x = 1"),
    ])
    by = {c.name: c for c in graph._by_key.values()}
    assert classify(by["decode"], graph) == REMOTE
    assert classify(by["dead"], graph) == NO_ENTRY


def test_calls_are_derived_from_the_body_when_the_surface_has_none():
    # PHP/Rust/Vyper/Solidity expose no call list; the edge is derived from `body`.
    graph = ReachGraph([
        Callable("entry", path="src/a.php", body="$this->helper();", is_entry=True),
        Callable("helper", path="src/a.php", body="doThing();"),
    ])
    by = {c.name: c for c in graph._by_key.values()}
    assert classify(by["helper"], graph) == REMOTE


def test_precedence_bound_then_client_then_internal_then_remote():
    graph = ReachGraph([Callable("e", path="src/x.c", is_entry=True)])
    # bounded beats everything
    assert classify(Callable("f", path="src/x.c",
                             body="n := ReadVarInt(r)\nif n > 8 {\n return\n}\nmake([]byte, n)",
                             is_entry=True), graph) == BOUNDED
    # a client tree beats a reachable entry
    assert classify(Callable("g", path="sdkapi/client.go", is_entry=True), graph) == CLIENT_SDK
    # internal/DB state beats a reachable entry
    assert classify(Callable("h", path="blockchain/ctautchainio.go", is_entry=True), graph) == DB_INTERNAL


def test_a_path_alone_is_unknown_never_remote():
    assert classify_path("src/foo.go") == UNKNOWN
    assert classify_path("tests/foo_test.go") == CLIENT_SDK
    assert classify_path("sdkapi/v1/tx.go") == CLIENT_SDK
    assert classify_path("blockchain/ctautchainio.go") == DB_INTERNAL


def test_a_flag_whose_function_is_not_in_the_surface_is_unknown():
    from blackheart.ingest import CandidateFlag
    flag = CandidateFlag(rule="r", category="c", severity_hint="high", contract="",
                         function="ghost", path="src/x.go", line=1, evidence="e",
                         rationale="", question="")
    out = annotate_flags([flag], [Callable("real", path="src/x.go", is_entry=True)])
    assert out[0].reachability == UNKNOWN


def test_vocabulary_and_rank_are_complete():
    assert ALLOWED <= set(RANK)
    assert RANK[REMOTE] < RANK[NO_ENTRY] < RANK[DB_INTERNAL] < RANK[CLIENT_SDK] < RANK[BOUNDED]


# ---------------------------------------------------------------- per-language adapters

def _go():
    mk = lambda n, p, b, calls=(), e=False: NS(name=n, path=p, receiver="", line=1, body=b,
                                               calls=tuple(calls), is_handler=e,
                                               is_consensus=False, is_http_handler=False)
    return NS(functions=(mk("handle", "rpc/server.go", "Decode(r)", ("Decode",), True),
                         mk("Decode", "wire/decode.go", "make([]byte, n)"),
                         mk("clientDo", "sdkapi/client.go", "make([]byte, n)"),
                         mk("dead", "wire/dead.go", "x = 1")))


def _java():
    mk = lambda n, p, b, calls=(), e=False: NS(name=n, path=p, class_name="C", line=1, body=b,
                                               calls=tuple(calls), is_entry=e, is_handler=False)
    return NS(methods=(mk("handle", "src/Controller.java", "helper();", ("helper",), True),
                       mk("helper", "src/Controller.java", "work();"),
                       mk("clientDo", "src/test/Client.java", "work();"),
                       mk("dead", "src/D.java", "x = 1;")))


def _csharp():
    mk = lambda n, p, b, calls=(), e=False: NS(name=n, path=p, class_name="C", line=1, body=b,
                                               calls=tuple(calls), is_entry=e, is_handler=False,
                                               class_is_controller=False, is_public=True)
    return NS(methods=(mk("Handle", "src/Controller.cs", "helper();", ("helper",), True),
                       mk("helper", "src/Controller.cs", "work();"),
                       mk("ClientDo", "src/test/Client.cs", "work();"),
                       mk("dead", "src/D.cs", "x = 1;")))


def _php():
    mk = lambda n, p, b, e=False: NS(name=n, path=p, class_name="C", line=1, body=b, is_entry=e)
    return NS(methods=(mk("handle", "src/Controller.php", "helper();", True),
                       mk("helper", "src/Controller.php", "work();"),
                       mk("clientDo", "tests/Client.php", "work();"),
                       mk("dead", "src/D.php", "x = 1;")))


def _rust():
    mk = lambda n, b, d=False: NS(name=n, enclosing_impl="", line=1, body=b, is_dispatchable=d)
    return NS(modules=(NS(path="src/lib.rs", functions=(mk("handle", "helper();", True),
                                                        mk("helper", "work();"),
                                                        mk("dead", "x = 1;"))),
                       NS(path="tests/it.rs", functions=(mk("client_do", "work();"),))))


def _vyper():
    mk = lambda n, b, e=False: NS(name=n, line=1, body=b, external=e)
    return NS(path="contracts/v.vy", functions=(mk("handle", "self.helper()", True),
                                                mk("helper", "self.x = 1"),
                                                mk("dead", "pass")))


def _solidity():
    mk = lambda n, b, e=False: NS(name=n, line=1, body=b, externally_callable=e)
    return NS(path="src/V.sol", name="V", functions=(mk("handle", "helper();", True),
                                                     mk("helper", "work();"),
                                                     mk("dead", "x = 1;")))


_ADAPTERS = {
    "go": (callables_from_go, _go, "Decode", "clientDo", "dead"),
    "java": (callables_from_java, _java, "helper", "clientDo", "dead"),
    "csharp": (callables_from_csharp, _csharp, "helper", "ClientDo", "dead"),
    "php": (callables_from_php, _php, "helper", "clientDo", "dead"),
    "rust": (callables_from_rust, _rust, "helper", "client_do", "dead"),
    "solidity": (callables_from_contract_surface, _solidity, "helper", None, "dead"),
    "vyper": (callables_from_vyper, _vyper, "helper", None, "dead"),
}


@pytest.mark.parametrize("language", list(_ADAPTERS))
def test_one_engine_classifies_every_language(language):
    adapter, report_fn, helper, client, dead = _ADAPTERS[language]
    callables = adapter(report_fn())
    graph = ReachGraph(callables)
    by = {c.name: c for c in callables}
    # an internal function reachable from an entry point is REMOTE in every language
    assert classify(by[helper], graph) == REMOTE, language
    # a copy in a client/test tree is CLIENT_SDK, not REMOTE
    if client is not None:
        assert classify(by[client], graph) == CLIENT_SDK, language
    # a function nobody reaches is NO_ENTRY
    assert classify(by[dead], graph) == NO_ENTRY, language


def test_end_to_end_go_tree_carries_a_reachability_label():
    import tempfile
    import pathlib
    from blackheart.ingest import ingest_go, evaluate_go
    d = pathlib.Path(tempfile.mkdtemp())
    (d / "go.mod").write_text("module example.com/x\n\ngo 1.23\n", encoding="utf-8")
    (d / "srv").mkdir()
    (d / "srv" / "rpc.go").write_text(
        'package srv\n\nimport "io"\n\n'
        'func handleSubmit(r io.Reader) {\n\tDecode(r)\n}\n\n'
        'func Decode(r io.Reader) []byte {\n\tn, _ := ReadVarInt(r)\n\treturn make([]byte, n)\n}\n\n'
        'func ReadVarInt(r io.Reader) (uint64, error) { return 0, nil }\n', encoding="utf-8")
    flags = evaluate_go(ingest_go(d))
    dec = next(f for f in flags if f.function == "Decode" and f.rule == "go-unbounded-varint-make")
    assert dec.reachability == REMOTE
    assert all(f.reachability in ALLOWED for f in flags)


def test_triage_tree_spans_go_and_solidity(tmp_path):
    from blackheart.reachability import triage_tree
    g = tmp_path / "go"
    (g / "srv").mkdir(parents=True)
    (g / "go.mod").write_text("module x\n\ngo 1.23\n", encoding="utf-8")
    (g / "srv" / "rpc.go").write_text(
        'package srv\nimport "io"\n'
        'func handle(r io.Reader) { Decode(r) }\n'
        'func Decode(r io.Reader) []byte { n, _ := ReadVarInt(r); return make([]byte, n) }\n'
        'func ReadVarInt(r io.Reader) (uint64, error) { return 0, nil }\n', encoding="utf-8")
    lang, rows = triage_tree(g)
    assert lang == "go"
    assert any(r["function"] == "Decode" and r["reachability"] == REMOTE for r in rows)

    s = tmp_path / "sol"
    s.mkdir()
    (s / "V.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract V {\n"
        "  function handle() external { helper(); }\n"
        "  function helper() internal { }\n"
        "  function dead() internal { }\n}\n", encoding="utf-8")
    lang, rows = triage_tree(s)
    by = {r["function"]: r["reachability"] for r in rows}
    assert lang == "solidity"
    assert by["handle"] == REMOTE and by["helper"] == REMOTE and by["dead"] == NO_ENTRY


def test_triage_tree_fails_closed_on_an_unsupported_target():
    from blackheart.reachability import triage_tree
    with pytest.raises(ValueError):
        triage_tree("/nonexistent/xyz")


def test_a_minified_vendor_bundle_is_not_an_entry_point():
    """QNAP's shipped jQuery/Underscore bundle is library code, not the app's."""
    from blackheart.reachability import NO_ENTRY, classify_path, vendor_bundle_signature

    lib = ("/*! jQuery v3.7.1 | (c) OpenJS Foundation | license MIT */\n"
           "!function(e,t){\"object\"==typeof module&&module.exports?module.exports=t()"
           ":e.jQuery=t()}(window,function(){var a=1;" + "var b=2;" * 9000 + "});")
    assert vendor_bundle_signature(lib)
    assert classify_path("portal/static/js/lib-core.min.js", lib) == NO_ENTRY


def test_an_app_bundle_that_registers_itself_stays_unknown():
    """The target's own minified app has an unresolved entry, never NOT_ENTRY."""
    from blackheart.reachability import UNKNOWN, classify_path, vendor_bundle_signature

    app = ('(function(){var a;a=angular.module("qcloud-ui",[]),'
           'a.directive("x",function(){return{}});' + "var b=2;" * 9000 + "})();")
    assert not vendor_bundle_signature(app)
    assert classify_path("portal/static/js/app-basic.min.js", app) == UNKNOWN


def test_an_unminified_source_file_is_unchanged():
    from blackheart.reachability import UNKNOWN, classify_path

    assert classify_path("src/util.js", "function f(x){ return eval(x) }\n") == UNKNOWN
