"""Tests for wiring the You.com duplicate check into the bounty gate.

The contract: ``duplicate_check`` is filled from the search; ``known_or_fixed``
is set only with the explicit ``assume_known`` opt-in; an operator's existing
evidence is never overwritten; and a provider failure is ``not searched``, never
a clean result.
"""

from __future__ import annotations

from blackheart.bounty import CandidateRecord
from blackheart.bounty.dedupe import candidate_view, dedupe_candidate
from blackheart.intelligence.providers import RoutedSearch
from blackheart.intelligence.youcom import IntelResult, Source


class FakeSearcher:
    def __init__(self, sources=None, *, raise_exc=None):
        self.sources = sources or []
        self.raise_exc = raise_exc
        self.calls = 0

    def search(self, query, *, count, order, allow_fallback, timeout):
        self.calls += 1
        if self.raise_exc is not None:
            raise self.raise_exc
        result = IntelResult(operation="search", ok=True, provider="you.com",
                             query=query)
        result.sources = list(self.sources)
        return RoutedSearch(ok=True, provider="you.com", result=result)


def _record(**overrides) -> CandidateRecord:
    fields = dict(
        candidate_id="FB-04",
        target="Fractal Bitcoin BRC-20 swap indexer (fractal-bitcoin/fractal-indexer)",
        component=("api/lib/brc20_swap/indexer/module_withdraw.go :: "
                   "ProcessInscribeWithdraw; api/lib/brc20_swap/uint128/uint128.go :: Add"),
        vulnerability_class="denial-of-service (integer overflow panic)",
        root_cause="uint128.Add panics on carry",
        demonstrated_impact="indexer crash",
    )
    fields.update(overrides)
    return CandidateRecord(**fields)


MATCH = Source(
    url="https://github.com/fractal-bitcoin/fractal-indexer/issues/1",
    title="ProcessInscribeWithdraw uint128 overflow panic in module withdraw",
    snippets=["ReadyToWithdrawAmount.Add panics on overflow"], provider="you.com",
)
UNRELATED = Source(url="https://example.com/weather",
                   title="Tomorrow's weather forecast", provider="you.com")


def test_view_maps_candidate_fields():
    view = candidate_view(_record())
    assert view.component.startswith("api/lib")
    assert "fractal-indexer" in view.target
    assert view.category.startswith("denial-of-service")


def test_strong_match_blocks_the_novelty_gate_but_is_not_a_known_claim():
    from blackheart.bounty.gate import duplicate_check_established

    record = _record()
    result = dedupe_candidate(record, searcher=FakeSearcher([MATCH]))
    assert result.status == "LIKELY_DUPLICATE"
    assert record.duplicate_check == f"possible known issue: {MATCH.url}"
    assert record.known_or_fixed is None      # a lead is not a verdict
    # ...and a strong match cannot be read as a cleared novelty check.
    assert duplicate_check_established(record.duplicate_check)[0] is False


def test_assume_known_is_explicit():
    record = _record()
    dedupe_candidate(record, searcher=FakeSearcher([MATCH]), assume_known=True)
    assert record.known_or_fixed is True


def test_no_match_records_searched_without_a_match():
    record = _record()
    dedupe_candidate(record, searcher=FakeSearcher([UNRELATED]))
    assert record.duplicate_check == "searched, no strong match"
    assert record.known_or_fixed is None


def test_provider_failure_is_not_searched():
    record = _record()
    dedupe_candidate(record, searcher=FakeSearcher(raise_exc=RuntimeError("down")))
    assert record.duplicate_check == "not searched"
    assert record.known_or_fixed is None


def test_existing_duplicate_check_is_not_overwritten():
    record = _record(duplicate_check="https://operator.example/check")
    dedupe_candidate(record, searcher=FakeSearcher([MATCH]))
    assert record.duplicate_check == "https://operator.example/check"


def test_explicit_known_or_fixed_is_not_overwritten():
    record = _record(known_or_fixed=False)
    dedupe_candidate(record, searcher=FakeSearcher([MATCH]), assume_known=True)
    assert record.known_or_fixed is False
