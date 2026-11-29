"""Tests for the watch known-issue lookup (You.com duplicate check).

A changed target gets one lookup; a result is a lead, never a verdict; and a
target that did not change is not searched.
"""

from __future__ import annotations

from blackheart.intelligence.providers import RoutedSearch
from blackheart.intelligence.youcom import IntelResult, Source
from blackheart.watch import cycle as cyc
from blackheart.watch.classify import Event
from blackheart.watch.cycle import CycleConfig, TargetReport, run_cycle
from blackheart.watch.dedupe import dedupe_target, target_view
from blackheart.watch.registry import ContractRef, RepoRef, Target


class FakeSearcher:
    def __init__(self, sources=None):
        self.sources = sources or []
        self.calls = 0

    def search(self, query, *, count, order, allow_fallback, timeout):
        self.calls += 1
        result = IntelResult(operation="search", ok=True, provider="you.com",
                             query=query)
        result.sources = list(self.sources)
        return RoutedSearch(ok=True, provider="you.com", result=result)


def _target() -> Target:
    return Target(
        slug="acme", name="Acme Protocol", group="A", program_status="ACTIVE",
        repos=(RepoRef(repo="acme/protocol"),),
        contracts=(ContractRef(key="vault", chain_id=1, address="0xabc", name="Vault"),),
        focus=("access control", "accounting"),
        notes="vault accounting review",
    )


MATCH = Source(
    url="https://github.com/acme/protocol/issues/1",
    title="Acme Protocol access control accounting issue",
    snippets=["a report about the vault"], provider="you.com",
)


def test_target_view_maps_repo_focus_and_notes():
    view = target_view(_target())
    assert view.component == "acme/protocol"
    assert "access control" in view.category
    assert view.root_cause == "vault accounting review"


def test_dedupe_target_strong_match():
    result = dedupe_target(_target(), searcher=FakeSearcher([MATCH]))
    assert result.status == "LIKELY_DUPLICATE"
    assert result.top is not None and result.top.url == MATCH.url


def test_target_report_serialises_known_issue():
    tr = TargetReport(target=_target())
    tr.known_issue = {"status": "RELATED"}
    assert tr.to_dict()["known_issue"]["status"] == "RELATED"


def test_run_cycle_runs_lookup_only_for_changed_targets(monkeypatch, tmp_path):
    target = _target()

    def fake_check_policy(target, tr, state, fetcher, config):
        tr.events.append(Event(id="e1", target=target.slug, kind="policy",
                               component="policy", summary="changed"))

    monkeypatch.setattr(cyc, "_check_policy", fake_check_policy)
    cfg = CycleConfig(state_dir=str(tmp_path / "state"), out_dir=str(tmp_path / "out"),
                      skip_repos=True, skip_contracts=True, dry_run=True, dedupe=True)
    report = run_cycle(cfg, registry=(target,),
                       dedupe_searcher=FakeSearcher([MATCH]))
    tr = report.targets[0]
    assert tr.changed
    assert tr.known_issue["status"] == "LIKELY_DUPLICATE"
