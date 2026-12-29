"""The learned-tactic corpus: provenance, mapping, idempotence, and its limits.

These tests are the acceptance bar for "BLACKHEART learns attack tactics from
open source without a human installing anything". They pin the three rules that
make an always-on learner safe:

* a tactic without provenance is refused, and a learned tactic whose class has no
  executable model is ``UNMAPPED`` and never usable;
* re-ingesting the same document adds nothing (content fingerprint), so an hourly
  run is cheap and the corpus does not grow with noise;
* a feed that cannot be read is ``SOURCE_UNAVAILABLE`` -- a gap with exit 2, never
  "nothing new".

No test here touches the network: the live feeds are exercised by hand and by the
``tactics ingest`` smoke run, not by the suite.
"""

from __future__ import annotations

import json

import pytest

from blackheart.tactics import (
    PROPOSED,
    UNMAPPED,
    USABLE,
    TacticCorpus,
    category_for,
    compose,
    extract,
    from_catalogue,
    from_incident_headings,
    from_incident_table,
    from_registry_entry,
    from_table_catalogue,
    ingest,
    make_tactic,
    match_text,
    match_tree,
    signals_for,
)
from blackheart.tactics.extract import MECHANISM_SIGNALS
from blackheart.tactics.feeds import CACHED, SOURCE_UNAVAILABLE, Feed, fetch, FeedCache
from blackheart.tactics.model import Provenance, Tactic

SWC_107 = """# Reentrancy

## Description

One of the major dangers of calling external contracts is that they can take over
the control flow. In the reentrancy attack, a malicious contract calls back into
the calling contract before the first invocation of the function is finished.

```solidity
function withdrawBalance() public {
    uint256 amountToWithdraw = userBalances[msg.sender];
    require(msg.sender.call.value(amountToWithdraw)());
    userBalances[msg.sender] = 0;
}
```
"""

INCIDENTS = """# Index

### 20261210 PREDICT - PREDICT on BNB Chain is a non-standard ERC20 whose
`balanceOf` view returns the real balance above a threshold, while `transfer`
and `_update` keep real balances intact. A pool settles debts by difference,
crediting a payer after a transfer minus the value `sync()` snapshotted before
it, and both reads go through the trojaned `balanceOf`. An attacker manipulates
the reported balance to borrow far more than the collateral.

### 20261120 Other - A short entry.
"""

CATALOGUE = """## Vulnerabilities

| Not So Smart Contract | Description |
| --- | --- |
| [Reentrancy](reentrancy) | Calling external contracts gives them control over execution |
| [Integer Overflow](integer_overflow) | Arithmetic in Solidity is not safe by default |
| [Something Unknown](x) | A class this engine has no model for at all |
"""


def _registry_tactic(**overrides):
    kwargs = dict(
        name="SWC-107 Reentrancy",
        family="state_machine",
        mechanism="A callee re-enters before the balance is cleared.",
        provenance=Provenance.of("SWC-107", SWC_107),
        category="callback-reentrancy",
        signals=(".call",),
    )
    kwargs.update(overrides)
    return make_tactic(**kwargs)


# --------------------------------------------------------------------------- #
# provenance and status are derived, never asserted
# --------------------------------------------------------------------------- #

def test_a_tactic_without_a_source_is_refused():
    with pytest.raises(ValueError):
        Provenance(source="  ")
    with pytest.raises(ValueError):
        Tactic(id="x", name="x", family="fund_release", mechanism="m",
               provenance=None)  # type: ignore[arg-type]


def test_a_tactic_without_a_modelled_class_is_unmapped_and_unusable():
    tactic = _registry_tactic(category="", signals=())
    assert tactic.status == UNMAPPED
    assert not tactic.usable
    # A class the engine cannot execute is a named gap, not a usable tactic.
    corpus = TacticCorpus()
    corpus.merge([tactic])
    assert corpus.usable() == ()
    assert corpus.gaps()[0]["status"] == UNMAPPED


def test_a_learned_tactic_with_a_class_and_a_signal_is_usable():
    tactic = _registry_tactic()
    assert tactic.status == USABLE
    assert tactic.usable
    assert tactic.probe == ""


# --------------------------------------------------------------------------- #
# extraction is deterministic and conservative
# --------------------------------------------------------------------------- #

def test_a_registry_entry_becomes_a_usable_tactic():
    tactic = from_registry_entry("SWC-107", "Reentrancy", SWC_107, source="SWC-107")
    assert tactic is not None
    assert tactic.category == "callback-reentrancy"
    assert tactic.status == USABLE
    assert ".call" in tactic.signals
    assert tactic.provenance.sha256


def test_a_dated_write_up_becomes_a_tactic_with_the_class_it_names():
    found = from_incident_headings(INCIDENTS, source="defi-hacks")
    assert found, "a dated write-up with a mechanism must yield a tactic"
    first = found[0]
    assert first.category
    assert first.signals
    # The short entry carries no mechanism, so it yields nothing.
    assert all("Other" not in t.name for t in found)


def test_a_bare_incident_name_is_a_lead_not_a_probe():
    found = from_incident_table("| date | name | loss |\n| --- | --- | --- |\n"
                                "| 20261210 | SomeProtocol | $1M |\n",
                                source="index")
    assert found
    assert found[0].status == PROPOSED
    assert found[0].signals == ()
    assert not found[0].usable


def test_a_catalogue_row_takes_the_class_fingerprint_as_its_signals():
    found = from_table_catalogue(CATALOGUE, source="catalogue")
    names = {t.name for t in found}
    assert "Reentrancy" in names and "Integer Overflow" in names
    reentrancy = next(t for t in found if t.name == "Reentrancy")
    assert reentrancy.category == "callback-reentrancy"
    assert ".call" in reentrancy.signals
    # A row whose class has no model is skipped, not guessed.
    assert "Something Unknown" not in names


def test_a_bullet_catalogue_is_read_when_there_is_no_table():
    found = from_catalogue("- Reentrancy - calling out gives control back\n"
                           "- Race Condition - transactions can be frontrun\n",
                           source="catalogue")
    assert {t.name for t in found} == {"Reentrancy", "Race Condition"}


def test_extract_dispatches_on_shape():
    assert extract(SWC_107, source="SWC-107", kind="registry")
    assert extract(INCIDENTS, source="i", kind="incidents")
    assert extract(CATALOGUE, source="c", kind="catalogue")
    # An unknown shape yields nothing rather than a fabricated tactic.
    assert extract("just prose with no mechanism", source="x", kind="markdown") == []


def test_a_generic_word_never_carries_a_tactic():
    assert category_for("the contract has a variable named scope") == ""
    assert signals_for("nothing code-shaped here", "callback-reentrancy") == ()
    # A hint is never a substring of a longer word: "unprivileged" is not
    # privilege escalation, and an audit finding says it constantly.
    assert category_for("an unprivileged caller") != "privilege-escalation"


# --------------------------------------------------------------------------- #
# the corpus: idempotent, content-addressed, honest about its gaps
# --------------------------------------------------------------------------- #

def test_merging_the_same_tactic_twice_adds_nothing(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    first = corpus.merge([_registry_tactic()])
    second = corpus.merge([_registry_tactic()])
    assert len(first.added) == 1
    assert second.added == ()
    assert second.unchanged == 1
    assert corpus.summary()["total"] == 1


def test_a_reworded_tactic_with_the_same_mechanism_is_one_tactic(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([_registry_tactic()])
    # Same name, family, category, mechanism and signals -> same fingerprint.
    report = corpus.merge([_registry_tactic(provenance=Provenance.of("other", "x"))])
    assert report.unchanged == 1
    assert corpus.summary()["total"] == 1


def test_a_different_mechanism_under_the_same_name_is_kept_apart(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([_registry_tactic()])
    other = _registry_tactic(mechanism="A different mechanism entirely.",
                             signals=(".delegatecall",))
    report = corpus.merge([other])
    assert report.added
    assert corpus.summary()["total"] == 2
    assert corpus.tactics[1].id != corpus.tactics[0].id


def test_the_corpus_round_trips_through_disk(tmp_path):
    path = tmp_path / "corpus.json"
    corpus = TacticCorpus(path=path)
    corpus.merge([_registry_tactic()])
    corpus.save()
    reloaded = TacticCorpus.load(path)
    assert reloaded.summary()["usable"] == 1
    assert reloaded.usable()[0].provenance.source == "SWC-107"


def test_a_corrupt_corpus_is_empty_not_trusted(tmp_path):
    path = tmp_path / "corpus.json"
    path.write_text("{not json", encoding="utf-8")
    assert TacticCorpus.load(path).tactics == []


# --------------------------------------------------------------------------- #
# matching and composition
# --------------------------------------------------------------------------- #

def test_a_tactic_matches_only_on_its_own_signal(tmp_path):
    tactic = _registry_tactic()
    hit = match_text(tactic, "function w() { msg.sender.call.value(x)(); }")
    assert hit is not None and ".call" in hit.hits
    assert match_text(tactic, "function safe() { balances[msg.sender] = 0; }") is None


def test_an_unusable_tactic_never_matches():
    proposed = _registry_tactic(proposed=True)
    assert proposed.status == PROPOSED
    assert match_text(proposed, ".call(") is None


def test_a_conjunction_needs_both_groups():
    chained = make_tactic("chain", "fund_release", "m",
                          Provenance.of("c", "t"), category="asset-theft",
                          signals=(".call",), context=("transfer(",))
    assert match_text(chained, "msg.sender.call") is None
    assert match_text(chained, "msg.sender.call then token.transfer(") is not None


def test_match_tree_reports_the_file_and_line(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text("contract V {\n  function f() public {\n"
                      "    msg.sender.call.value(1)();\n  }\n}\n", encoding="utf-8")
    matches = match_tree([_registry_tactic()], tmp_path)
    assert matches and matches[0].file.endswith("V.sol")
    assert matches[0].line == 3


def test_composition_is_declared_and_stays_proposed(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "c.json")
    corpus.merge([_registry_tactic(), make_tactic(
        "Withdraw", "fund_release", "Pays out without debiting.",
        Provenance.of("x", "y"), category="asset-theft", signals=("withdraw",))])
    composed = compose(corpus)
    assert composed, "a declared pair must compose"
    assert all(t.status == PROPOSED for t in composed)
    assert all(not t.usable for t in composed)
    # The chain requires the first mechanism *and* the second.
    chain = composed[0]
    assert chain.signals and chain.context


# --------------------------------------------------------------------------- #
# feeds: a missing source is a gap, never "nothing new"
# --------------------------------------------------------------------------- #

def test_an_offline_feed_that_was_never_cached_is_source_unavailable(tmp_path):
    cache = FeedCache(tmp_path)
    status, body, detail = fetch("https://example.invalid/x", cache, offline=True)
    assert status == SOURCE_UNAVAILABLE
    assert body == ""
    assert "offline" in detail


def test_an_offline_feed_serves_what_was_cached(tmp_path):
    cache = FeedCache(tmp_path)
    cache.put("https://example.invalid/x", body=SWC_107)
    status, body, _ = fetch("https://example.invalid/x", cache, offline=True)
    assert status == CACHED
    assert body == SWC_107


def test_ingest_reports_each_feed_and_never_invents_tactics(tmp_path):
    feed = Feed(id="unreachable", kind="registry", url="https://example.invalid/x")
    report = ingest([feed], cache_dir=tmp_path, offline=True)
    assert report.tactics == []
    assert [r.status for r in report.results] == [SOURCE_UNAVAILABLE]
    assert report.to_dict()["unavailable"] == ["unreachable"]


def test_the_live_feeds_are_declared_and_keyless():
    from blackheart.tactics.feeds import FEEDS

    assert {f.id for f in FEEDS} >= {"swc-registry", "defi-hacks",
                                     "not-so-smart-contracts", "sherlock-audit"}
    assert all(f.url.startswith("https://") for f in FEEDS)
    # No credential, no token, no query-string key: these must work on a clean host.
    assert not any("token" in f.url or "key=" in f.url for f in FEEDS)


# --------------------------------------------------------------------------- #
# the CLI wires the corpus and never lies about a missing feed
# --------------------------------------------------------------------------- #

def test_the_cli_reports_status_and_exits_zero(tmp_path, capsys):
    from blackheart.cli import main

    corpus = tmp_path / "corpus.json"
    store = TacticCorpus(path=corpus)
    store.merge([_registry_tactic()])
    store.save()
    assert main(["tactics", "status", "--corpus", str(corpus), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["usable"] == 1


def test_the_cli_exits_two_when_a_feed_is_unavailable(tmp_path, capsys):
    from blackheart.cli import main

    # Offline with nothing cached: every feed is SOURCE_UNAVAILABLE -> exit 2.
    code = main(["tactics", "ingest", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--json"])
    assert code == 2
    assert "SOURCE_UNAVAILABLE" in capsys.readouterr().err


def test_the_guide_names_the_new_commands():
    from blackheart.product import COMMAND_GROUPS

    names = {name for group in COMMAND_GROUPS.values() for name in group}
    assert {"tactics", "pursue"} <= names


# --------------------------------------------------------------- learned chains
def test_observation_reads_classes_in_mention_order():
    """A document names classes in an order; the pair is directed by it."""
    from blackheart.tactics.extract import categories_in, observe

    text = ("The attacker manipulated the oracle price, then drained the funds "
            "without authorization.")
    found = categories_in(text)
    assert found[0] == "oracle-manipulation"
    assert "asset-theft" in found and "auth-bypass" in found
    pairs = observe(text, document="d1", source="feed")
    assert ("oracle-manipulation", "asset-theft") in {(p.first, p.second) for p in pairs}


def test_support_counts_distinct_documents_not_repeats(tmp_path):
    """Re-ingesting one document cannot inflate a chain into existence."""
    from blackheart.tactics.extract import observe

    text = "the oracle price was manipulated and the funds were drained"
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    assert corpus.observe(observe(text, document="d1")) == 1
    assert corpus.observe(observe(text, document="d1")) == 0
    assert corpus.observed_edges(min_support=2) == {}
    assert corpus.observe(observe(text, document="d2")) == 1
    assert list(corpus.observed_edges(min_support=2)) == ["oracle-manipulation|asset-theft"]


def test_a_chain_can_be_learned_from_documents_alone(tmp_path):
    """An observed pair the declared table does not contain still composes."""
    from blackheart.tactics.compose import MODELLED, class_pairs

    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    declared = {(f, s) for f, s, _, _ in class_pairs(corpus)}
    first, second = next((a, b) for a in MODELLED for b in MODELLED
                         if a != b and (a, b) not in declared)
    corpus.merge([_tactic(f"a {first} tactic", first),
                  _tactic(f"a {second} tactic", second, mechanism="take the value out")])
    corpus.observe([_pair(first, second, "d1"), _pair(first, second, "d2")])
    chains = [t for t in compose(corpus) if t.provenance.source.endswith("observed")]
    assert chains, "an observed pair must compose without a declared entry"
    assert chains[0].provenance.source == "blackheart-composition:observed"
    assert "observed in 2 public document" in chains[0].limitations


def _tactic(name: str, category: str, *, mechanism: str = "manipulate the settlement",
            family: str = "fund_release"):
    return make_tactic(name=name, family=family, mechanism=mechanism,
                       provenance=Provenance.of("test", name), category=category,
                       signals=MECHANISM_SIGNALS.get(category, ())[:2])


def _pair(first: str, second: str, document: str):
    from blackheart.tactics.extract import ObservedPair

    return ObservedPair(first, second, document, "test")


def test_one_chain_per_class_pair(tmp_path):
    """Two tactics of a class do not make two copies of the same question."""
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([
        _tactic("oracle one", "oracle-manipulation", mechanism="manipulate the price"),
        _tactic("oracle two", "oracle-manipulation", mechanism="move the price oracle"),
        _tactic("drain", "asset-theft", mechanism="withdraw the assets"),
    ])
    chains = compose(corpus)
    assert chains, "usable tactics on both sides must compose"
    keys = [(c.category, c.id) for c in chains]
    assert len({k[0] for k in keys}) == len(keys), "one chain per class pair"
    assert len({c.id for c in chains}) == len(chains)


def test_nearest_class_is_a_lead_from_modelled_classes_only():
    """A gap names the closest *modelled* class; it never invents a category."""
    from blackheart.tactics.compose import MODELLED, nearest_category

    tactic = make_tactic(name="Vault4626 hook rounding", family="market",
                         provenance=Provenance.of("test", "x"),
                         mechanism="a share price hook rounds in the caller's favour")
    nearest = nearest_category(tactic)
    assert nearest, "a tactic with recognisable words must name a neighbour"
    assert {c for c, _ in nearest} <= set(MODELLED)
    assert all(score >= 1 for _, score in nearest)


def test_an_unmodelled_mechanism_that_speaks_like_the_target_is_reported(tmp_path):
    """The engine says so when a target resembles a mechanism it cannot execute."""
    from blackheart.tactics.compose import unmodelled_mechanisms

    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([make_tactic(
        name="Vault4626 share price manipulation",
        family="market",
        provenance=Provenance.of("test", "v"),
        mechanism="the vault share price is manipulated through a donation")])
    hit = unmodelled_mechanisms(corpus, "contract Vault { uint sharePrice; } "
                                        "// vault donation changes the share price")
    assert hit and hit[0]["name"].startswith("Vault4626")
    assert unmodelled_mechanisms(corpus, "contract Queue { struct Item {} }") == ()


def test_the_gaps_command_names_a_neighbour_for_every_gap(tmp_path, capsys):
    """`tactics gaps` is the model backlog: every gap carries a nearest class."""
    from blackheart.cli import cmd_tactics

    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([make_tactic(name="odd mechanism", family="market",
                              provenance=Provenance.of("test", "o"),
                              mechanism="the settlement hook misprices the queue")])
    corpus.save()
    args = type("A", (), {"sub": "gaps", "corpus": str(corpus.path), "json": True})()
    assert cmd_tactics(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["gaps"]
    assert payload["gaps"][0]["nearest"], "a gap with no neighbour is still named"
    assert payload["modelled_classes"]


def test_the_edges_command_reports_support_and_origin(tmp_path, capsys):
    """`tactics edges` separates what the documents support from the prior."""
    from blackheart.cli import cmd_tactics

    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.observe([_pair("oracle-manipulation", "asset-theft", "d1"),
                    _pair("oracle-manipulation", "asset-theft", "d2")])
    corpus.save()
    args = type("A", (), {"sub": "edges", "corpus": str(corpus.path), "json": True,
                          "min_support": 2})()
    assert cmd_tactics(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["supported"] >= 1
    row = next(p for p in payload["pairs"]
               if (p["first"], p["second"]) == ("oracle-manipulation", "asset-theft"))
    assert row["origin"] == "observed" and row["support"] == 2


# --------------------------------------------------------------------------- #
# Executed evidence: the corpus learns from code, not only from documents
# --------------------------------------------------------------------------- #
def _corpus(tmp_path):
    from blackheart.tactics.corpus import TacticCorpus

    return TacticCorpus(path=tmp_path / "corpus.json")


def test_a_reproduction_is_recorded_in_the_codes_own_terms(tmp_path):
    corpus = _corpus(tmp_path)
    assert corpus.record_execution(target="js-ts:Token", invariant="conservation",
                                   operation="transfer", depth=1, control="CONTROL_CLEAN")
    assert corpus.executions == [{"target": "js-ts:Token", "invariant": "conservation",
                                  "operation": "transfer", "depth": 1,
                                  "control": "CONTROL_CLEAN"}]
    # a re-run is not new evidence
    assert not corpus.record_execution(target="js-ts:Token", invariant="conservation",
                                       operation="transfer", depth=1,
                                       control="CONTROL_CLEAN")
    assert len(corpus.executions) == 1


def test_an_execution_survives_a_save_and_load(tmp_path):
    from blackheart.tactics.corpus import TacticCorpus

    corpus = _corpus(tmp_path)
    corpus.record_execution(target="Bank", invariant="solvency", operation="withdraw")
    corpus.save()
    reloaded = TacticCorpus.load(corpus.path)
    assert reloaded.executions[0]["operation"] == "withdraw"


def test_an_executed_edge_outranks_the_documents(tmp_path):
    from blackheart.tactics.compose import class_pairs

    corpus = _corpus(tmp_path)
    corpus.observe_execution("callback-reentrancy", "asset-theft", target="Bank",
                             invariant="conservation", witness=1)
    pairs = class_pairs(corpus)
    assert ("callback-reentrancy", "asset-theft", "executed", 1) in pairs
    executed = tuple(p for p in pairs if p[2] == "executed")
    assert pairs[:len(executed)] == executed, "executed pairs must come first"


def test_a_document_edge_stays_declared_and_is_not_counted_as_executed(tmp_path):
    from blackheart.tactics.extract import ObservedPair

    corpus = _corpus(tmp_path)
    corpus.observe([ObservedPair("oracle-manipulation", "asset-theft", "doc-1", "src")])
    corpus.observe([ObservedPair("oracle-manipulation", "asset-theft", "doc-2", "src")])
    assert corpus.executed_edges() == {}
    assert "oracle-manipulation|asset-theft" in corpus.observed_edges()
    summary = corpus.summary()
    assert summary["edges_executed"] == 0
    assert summary["edges_supported"] == 1


def test_a_pursuit_reproduction_writes_the_execution(tmp_path, monkeypatch):
    """The end-to-end path: a reproduced round leaves code-level evidence."""
    monkeypatch.setenv("BLACKHEART_TACTICS", str(tmp_path / "corpus.json"))
    vuln = tmp_path / "vuln"
    guard = tmp_path / "guard"
    vuln.mkdir()
    guard.mkdir()
    (vuln / "token.js").write_text(
        "export class Token {\n"
        "  constructor() { this.balances = {}; this.total = 0; }\n"
        "  transfer(from, to, amount) { this.balances[to] += amount; }\n"
        "}\n", encoding="utf-8")
    (guard / "token.js").write_text(
        "export class Token {\n"
        "  constructor() { this.balances = {}; this.total = 0; }\n"
        "  transfer(from, to, amount) {\n"
        "    if (this.balances[from] < amount) throw new Error('x');\n"
        "    this.balances[from] -= amount;\n"
        "    this.balances[to] += amount;\n"
        "  }\n"
        "}\n", encoding="utf-8")
    from blackheart.pursuit import pursue

    result = pursue(str(vuln), control_source=str(guard), rounds=1, depth=2,
                    budget_seconds=60)
    assert result.status == "CERTIFIED_LEAD"
    assert result.executed_edges, result.notes
    edge = result.executed_edges[0]
    assert edge["operation"] == "transfer"
    assert edge["invariant"] == "conservation"
    assert edge["control"] == "CONTROL_CLEAN"

    from blackheart.tactics.corpus import TacticCorpus

    corpus = TacticCorpus.load(tmp_path / "corpus.json")
    assert corpus.executions and corpus.executions[0]["target"] == "js-ts:Token"


# --------------------------------------------------------------------------- #
# audit findings: the freshest public corpus, still provenance-or-nothing
# --------------------------------------------------------------------------- #

FINDING = """# Missing authorisation on `withdraw`

High

### Summary

The `withdraw(uint256)` function pays `msg.sender` without checking that the
caller owns the position, so any caller can drain another account.

### Root Cause

No `require(position.owner == msg.sender)` in `withdraw`.

### Impact

Any unprivileged caller can drain the position.
"""

REPORT = """# Issue H-1: Withdraw has no owner check

## Summary

`withdraw(uint256)` pays `msg.sender` without checking ownership.

## Root Cause

The function never compares `position.owner` with `msg.sender`.

# Issue M-1: Precision loss in `convertToShares`

## Summary

`convertToShares(amount)` rounds down, so a repeated deposit loses value.

# Issue L-1: Missing comment

No code-shaped signal here, so this is not a tactic.
"""


def test_an_audit_finding_becomes_a_tactic_with_its_severity():
    from blackheart.tactics import from_finding

    found = from_finding(FINDING, source="sherlock-audit/contest/001.md")
    assert len(found) == 1
    tactic = found[0]
    assert tactic.name.startswith("High ")
    assert tactic.category == "auth-bypass"
    assert "withdraw" in tactic.signals
    assert tactic.provenance.sha256


def test_a_finding_with_no_code_signal_is_not_a_tactic():
    from blackheart.tactics import from_finding

    assert from_finding("# Missing comment\n\nA low issue with no code.",
                        source="x") == []


def test_a_contest_report_is_read_issue_by_issue():
    from blackheart.tactics import from_audit_report

    found = from_audit_report(REPORT, source="sherlock-audit/contest")
    names = [t.name for t in found]
    assert any(name.startswith("High H-1:") for name in names)
    assert any(name.startswith("Medium M-1:") for name in names)
    # The L issue carries no code signal, so it is not recorded as a probe.
    assert not any(name.startswith("Low L-1:") for name in names)
    assert len({t.id for t in found}) == len(found)


def test_a_judging_tree_is_sampled_across_directories():
    from blackheart.tactics.feeds import _spread

    paths = [(f"repo/r{i}", "main", f"{i:03d}-M/{n:03d}.md")
             for i in range(3) for n in range(4)]
    picked = _spread(paths, 5)
    assert len(picked) == 5
    # Breadth: the first five are not four copies of the first directory.
    assert len({p.split("/")[0] for _, _, p in picked}) == 3


def test_the_contest_api_reads_the_report_and_skips_a_pending_contest(monkeypatch):
    from blackheart.tactics import feeds

    listing = json.dumps({"items": [
        {"id": 1, "status": "FINISHED", "title": "Old Contest"},
        {"id": 2, "status": "FINISHED", "title": "Pending Contest"},
    ]})
    detail_old = json.dumps({"report": REPORT})
    detail_pending = json.dumps({"report": ""})

    def fake_fetch(url, cache, *, timeout=20.0, offline=False):
        if url == "https://audits.example/contests":
            return feeds.FRESH, listing, "ok"
        if url.endswith("/1"):
            return feeds.FRESH, detail_old, "ok"
        if url.endswith("/2"):
            return feeds.FRESH, detail_pending, "ok"
        raise AssertionError(url)

    monkeypatch.setattr(feeds, "fetch", fake_fetch)
    feed = feeds.Feed(id="audit", kind="audit-api",
                      url="https://audits.example/contests", limit=4)
    result, tactics, observations = feeds._audit_api(
        feed, feeds.FeedCache("/tmp/blackheart-test-cache"), timeout=1,
        offline=False, limit=4, retrieved_at="now")
    assert result.status == feeds.FRESH
    assert result.tactics == len(tactics)
    assert len(tactics) >= 1
    assert observations
    assert all(t.provenance.source.startswith("audit/old-contest#") for t in tactics)
