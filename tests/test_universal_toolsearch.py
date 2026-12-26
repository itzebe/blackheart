"""Web tool discovery: what it proposes, what it refuses, and what it installs.

The network is the one thing a test must not depend on, so every provider here is
driven through the module's own HTTP seam (``toolsearch._get_json``). What is
*not* faked is the logic under test: the relevance rule, the CLI-vs-library
decision, the recipe shape, the gap wiring and the install path all run for real.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from blackheart.universal import toolsearch
from blackheart.universal.gaps import (CapabilityGap, GapReport, _search_for_gap,
                                       needs_search)
from blackheart.universal.toolsearch import (CAPABILITIES, Candidate,
                                             DiscoveryResult, NpmProvider,
                                             _relevance)

ROOT = Path(__file__).resolve().parents[1]


# -- the relevance rule: a name is the evidence -------------------------- #

def test_a_tool_named_after_the_capability_is_relevant():
    assert _relevance("toncli", "a TON CLI", core=("ton",), support=("cli",)) == ""


def test_a_description_that_merely_mentions_the_word_is_not():
    reason = _relevance("monkeytype", "a ton of features for typing",
                        core=("ton",), support=("cli",))
    assert reason != ""


def test_core_and_support_in_the_description_is_relevant():
    assert _relevance("hello-world", "compile and run a stellar contract",
                      core=("stellar",), support=("contract",)) == ""


def test_an_index_page_is_never_a_tool():
    reason = _relevance("awesome-ton", "a curated list of ton tools",
                        core=("ton",), support=("cli",))
    assert "index/collection/template" in reason


def test_every_searchable_capability_carries_a_query_and_a_core_word():
    for capability, spec in CAPABILITIES.items():
        assert spec.get("core"), capability
        assert spec.get("query"), capability


# -- providers, through the module's own HTTP seam ----------------------- #

def test_github_provider_parses_search_results(monkeypatch):
    payload = {"items": [
        {"name": "tonkit", "full_name": "acme/tonkit",
         "description": "TON toolchain",
         "stargazers_count": 1200, "html_url": "https://github.com/acme/tonkit",
         "license": {"spdx_id": "MIT"}, "pushed_at": "2026-12-01T00:00:00Z"},
    ]}
    seen = {}

    def fake(url, **kwargs):
        seen["url"] = url
        return payload, ""

    monkeypatch.setattr(toolsearch, "_get_json", fake)
    hits, error = toolsearch.GitHubProvider().search("ton", 5)
    assert error == "" and hits
    assert hits[0]["name"] == "tonkit"
    assert hits[0]["repository"] == "https://github.com/acme/tonkit"
    assert hits[0]["licence"] == "MIT"
    assert "in%3Aname%2Cdescription" in seen["url"]
    # Best-match order, never a star count: a popular unrelated repo must not win.
    assert "sort=stars" not in seen["url"]


def test_github_provider_reports_an_error_instead_of_an_empty_success(monkeypatch):
    monkeypatch.setattr(toolsearch, "_get_json", lambda url, **kw: (None, "HTTP 403"))
    hits, error = toolsearch.GitHubProvider().search("ton", 3)
    assert hits == [] and "403" in error


def test_npm_lookup_separates_a_cli_from_a_library(monkeypatch):
    def fake(url, **kwargs):
        if url.endswith("/sui-cli"):
            return {"name": "sui-cli", "dist-tags": {"latest": "1.2.3"},
                    "versions": {"1.2.3": {"bin": {"sui": "bin/sui"},
                                           "description": "CLI"}}}, ""
        return {"name": "@ton/sandbox", "dist-tags": {"latest": "0.9.0"},
                "versions": {"0.9.0": {"description": "a library"}}}, ""

    monkeypatch.setattr(toolsearch, "_get_json", fake)
    provider = NpmProvider()
    cli, _ = provider.lookup("sui-cli")
    lib, _ = provider.lookup("@ton/sandbox")
    assert cli["bin"] is True
    assert lib["bin"] is False


def test_a_candidate_is_installable_only_with_a_pinned_recipe():
    unpinned = Candidate(capability="ton", name="acme/tonkit",
                         recipe={"kind": "pip", "package": "toncli"})
    pinned = Candidate(capability="ton", name="acme/tonkit",
                       recipe={"kind": "pip", "package": "toncli",
                               "version": "0.0.43"})
    assert not unpinned.installable
    assert pinned.installable
    assert "no pinned version" in " ".join(unpinned.recipe_blockers(allow_unpinned=False))
    assert "no pinned version" in " ".join(unpinned.recipe_blockers(allow_unpinned=True))


def test_a_shell_pipe_installer_is_never_a_recipe():
    candidate = Candidate(capability="ton", name="x",
                          recipe={"kind": "shell", "command": "curl x | sh"})
    assert not candidate.installable
    assert "shell-pipe" in " ".join(candidate.blockers or
                                    candidate.recipe_blockers(allow_unpinned=True))


def test_a_discovery_with_no_answering_provider_is_never_ok():
    result = DiscoveryResult(capability="ton", query="ton",
                             providers={"github": {"status": "ERROR",
                                                   "detail": "HTTP 403"}})
    assert not result.searched
    assert result.status != "OK"


# -- gap wiring: propose, never install ---------------------------------- #

class _StubSearch:
    def __init__(self, candidates):
        self.candidates = candidates
        self.calls = []

    def search(self, capability, *, limit=3):
        self.calls.append((capability, limit))
        return DiscoveryResult(capability=capability, query=capability,
                               candidates=list(self.candidates),
                               providers={"github": {"status": "OK"}})


def _gap(tool="toncli", status="UNREGISTERED"):
    return CapabilityGap(capability=f"{tool} runtime", required_for=f"{tool} runtime",
                         status=status, tool=tool, kind="runtime")


def test_a_missing_required_capability_is_what_gets_searched():
    assert needs_search(_gap())
    assert needs_search(_gap(status="MANUAL"))
    assert not needs_search(_gap(status="PRESENT"))
    assert not needs_search(_gap(status="INSTALLED"))
    optional = _gap()
    optional.required = False
    assert not needs_search(optional)


def test_a_search_fills_proposals_and_installs_nothing():
    candidate = Candidate(capability="toncli", name="acme/tonkit",
                          summary="TON toolchain",
                          recipe={"kind": "pip", "package": "toncli",
                                  "version": "0.0.43"})
    gap = _gap()
    stub = _StubSearch([candidate])
    gap.proposals = _search_for_gap(gap, stub, limit=2)
    assert stub.calls == [("toncli", 2)]
    assert gap.proposals[0]["name"] == "acme/tonkit"
    report = GapReport(source="s", gaps=[gap])
    assert report.searchable == [gap]
    assert gap.status == "UNREGISTERED", "a proposal is not an installation"


def test_a_search_that_raises_is_recorded_as_an_error_not_a_crash():
    class Broken:
        def search(self, capability, *, limit=3):
            raise RuntimeError("network down")

    proposals = _search_for_gap(_gap(), Broken(), limit=2)
    assert proposals and "network down" in proposals[0]["error"]


def test_unpinned_proposals_do_not_make_a_gap_searchable():
    gap = _gap()
    gap.proposals = [Candidate(capability="toncli", name="x",
                               recipe={"kind": "pip", "package": "x"}).to_dict()]
    report = GapReport(source="s", gaps=[gap])
    assert report.searched and report.searchable == []
