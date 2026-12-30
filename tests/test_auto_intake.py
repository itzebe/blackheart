"""Auto intake: a brief becomes a registry record, and the record becomes work.

Every test injects the reader, so nothing here touches the network. The bar is
that registration is fail-closed: a policy is read first-party or the program is
not registered, a record never carries a participation permission, and a refusal
leaves the registry exactly as it was.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from blackheart.program_intel.preflight import Document
from blackheart.recruit.assess import assess, verify_policy
from blackheart.recruit.auto import (
    Brief,
    auto_work,
    first_party,
    load_brief,
    register_program,
    render_auto,
    status_evidence,
)
from blackheart.recruit.run import RecruitResult
from blackheart.recruit.assess import RecruitDecision
from blackheart.watch.registry import load_overlay, load_registry

POLICY = """Acme Security Policy

Acme runs a bug bounty program for the code in this repository. Rewards are paid
in USDC and depend on severity. Reports must include a reproducible proof of
concept. The scope is the Solidity contracts in src/ on the main branch.
"""


def reader_for(text: str, *, final_url: str = "", error: str = ""):
    def read(url: str, *, timeout: float = 25.0):
        document = Document(
            source=url,
            kind="policy",
            sha256=hashlib.sha256(text.encode()).hexdigest() if not error else "",
            retrieved_at="2026-12-30T00:00:00+00:00",
            chars=len(text),
            final_url=final_url or url,
            error=error,
        )
        return document, ("" if error else text)

    return read


def brief(**overrides) -> Brief:
    base = dict(
        slug="acme",
        name="Acme",
        site="acme.example",
        policy_urls=("https://acme.example/security",),
        repos=("acme/protocol",),
    )
    base.update(overrides)
    return Brief(**base)


def test_a_first_party_policy_registers_and_the_gates_stay_false(tmp_path: Path):
    registration = register_program(brief(), registry_root=tmp_path,
                                    read=reader_for(POLICY))
    assert registration.status == "REGISTERED", registration.reasons
    assert registration.record.endswith("acme.json")
    targets = load_overlay(tmp_path)
    assert [t.slug for t in targets] == ["acme"]
    target = targets[0]
    assert target.program_status == "ACTIVE"
    assert target.submission_permitted is False
    assert target.eligibility.participation_authorized is False
    assert target.eligibility.platform_participation_allowed is False
    assert target.eligibility.ai_agent_allowed == "unknown"
    assert "bug bounty program" in target.notes
    assert registration.policy["sha256"] == hashlib.sha256(POLICY.encode()).hexdigest()


def test_a_third_party_copy_of_the_policy_is_refused(tmp_path: Path):
    registration = register_program(
        brief(policy_urls=("https://aggregator.example.net/acme",)),
        registry_root=tmp_path, read=reader_for(POLICY))
    assert registration.status == "REFUSED"
    assert any("not the program's policy" in r for r in registration.reasons)
    assert load_overlay(tmp_path) == ()


def test_a_plain_http_policy_is_refused_before_it_is_fetched(tmp_path: Path):
    def explode(url, *, timeout=25.0):  # pragma: no cover - must not be called
        raise AssertionError("a non-https policy must not be fetched")

    registration = register_program(
        brief(policy_urls=("http://acme.example/security",)),
        registry_root=tmp_path, read=explode)
    assert registration.status == "REFUSED"
    assert any("not https" in r for r in registration.reasons)
    assert any("NOT VERIFIED" in r for r in registration.reasons)


def test_the_programs_own_repository_is_first_party(tmp_path: Path):
    url = "https://raw.githubusercontent.com/acme/protocol/main/SECURITY.md"
    ok, basis = first_party(url, site="acme.example", repos=("acme/protocol",))
    assert ok, basis
    registration = register_program(
        brief(policy_urls=(url,)), registry_root=tmp_path, read=reader_for(POLICY))
    assert registration.status == "REGISTERED"
    other, why = first_party(url, site="acme.example", repos=("someone/else",))
    assert not other and "no repository the brief lists" in why


def test_a_bounty_platform_is_first_party(tmp_path: Path):
    url = "https://immunefi.com/bug-bounty/acme/"
    ok, basis = first_party(url, site="acme.example", repos=())
    assert ok and "bounty platform" in basis
    registration = register_program(
        brief(policy_urls=(url,), repos=()), registry_root=tmp_path,
        read=reader_for(POLICY))
    assert registration.status == "REGISTERED"
    assert load_overlay(tmp_path)[0].platforms == ("immunefi",)


def test_a_path_that_serves_the_home_page_registers_nothing(tmp_path: Path):
    registration = register_program(
        brief(), registry_root=tmp_path,
        read=reader_for("<html>welcome</html>", final_url="https://acme.example/"))
    assert registration.status == "REFUSED"
    assert any("home page" in r for r in registration.reasons)
    assert load_overlay(tmp_path) == ()


def test_a_redirect_to_another_site_is_refused(tmp_path: Path):
    registration = register_program(
        brief(), registry_root=tmp_path,
        read=reader_for(POLICY, final_url="https://elsewhere.example.net/policy"))
    assert registration.status == "REFUSED"
    assert any("redirects to" in r for r in registration.reasons)
    assert load_overlay(tmp_path) == ()


def test_a_policy_silent_on_its_status_registers_unverified(tmp_path: Path):
    silent = "This page lists the contracts. Nothing else is stated here."
    registration = register_program(brief(), registry_root=tmp_path,
                                    read=reader_for(silent))
    assert registration.status == "REGISTERED"
    assert load_overlay(tmp_path)[0].program_status == "UNVERIFIED"
    status, evidence = status_evidence(silent)
    assert status == "UNVERIFIED" and evidence == ""


def test_a_closed_program_is_recorded_as_closed(tmp_path: Path):
    closed = "The bug bounty program has ended. We no longer accept reports."
    registration = register_program(brief(), registry_root=tmp_path,
                                    read=reader_for(closed))
    assert registration.status == "REGISTERED"
    assert load_overlay(tmp_path)[0].program_status == "CLOSED"


def test_an_unreadable_policy_registers_nothing(tmp_path: Path):
    registration = register_program(brief(), registry_root=tmp_path,
                                    read=reader_for("", error="404 Not Found"))
    assert registration.status == "BLOCKED_POLICY"
    assert any("OFFICIAL BOUNTY POLICY NOT VERIFIED" in r
               for r in registration.reasons)
    assert load_overlay(tmp_path) == ()


def test_registering_twice_updates_one_record(tmp_path: Path):
    first = register_program(brief(), registry_root=tmp_path, read=reader_for(POLICY))
    second = register_program(brief(), registry_root=tmp_path, read=reader_for(POLICY))
    assert first.updated is False and second.updated is True
    assert [t.slug for t in load_overlay(tmp_path)] == ["acme"]
    index = json.loads((tmp_path / "index.json").read_text())
    assert index["count"] == 1


def test_a_brief_without_a_policy_is_refused_before_any_fetch(tmp_path: Path):
    path = tmp_path / "brief.json"
    path.write_text(json.dumps({"programs": [{"slug": "acme", "site": "acme.example"}]}))
    with pytest.raises(ValueError, match="no policy_urls"):
        load_brief(path)


def test_an_automation_ban_registers_the_program_and_the_decision_refuses(tmp_path: Path):
    banned = POLICY + "\nAutomated scanning of the source is prohibited.\n"
    registration = register_program(brief(), registry_root=tmp_path,
                                    read=reader_for(banned))
    assert registration.status == "REGISTERED"
    target = load_overlay(tmp_path)[0]
    assert any("restricts automated analysis of the source" in r
               for r in target.restrictions)
    from blackheart.recruit.programs import candidate_from_target

    candidate = candidate_from_target(target)
    decision = assess(candidate, verify_policy(candidate, read=reader_for(banned)))
    assert decision.status == "BLOCKED_AUTOMATION"
    assert decision.ready is False


def test_auto_work_registers_then_starts_the_run(tmp_path: Path, monkeypatch):
    path = tmp_path / "brief.json"
    path.write_text(json.dumps({"programs": [
        {"slug": "acme", "name": "Acme", "site": "acme.example",
         "policy_urls": ["https://acme.example/security"],
         "repos": ["acme/protocol"]}]}))
    calls: list[str] = []

    def fake_run(candidate, **kwargs):
        calls.append(candidate.slug)
        result = RecruitResult(decision=RecruitDecision(
            slug=candidate.slug, status="READY",
            permission="READ_ONLY_SOURCE_REVIEW"))
        result.status = "INCOMPLETE"
        result.mission = {"status": "INCOMPLETE", "finding_status": "UNCONFIRMED",
                          "determination": "UNRESOLVED", "blockers": ["model coverage"]}
        return result

    monkeypatch.setattr("blackheart.recruit.auto.register_program",
                        _with_reader(reader_for(POLICY)))
    result = auto_work(path, out_dir=tmp_path / "out", registry_root=tmp_path / "reg",
                       recruit_fn=fake_run)
    assert result.status == "COMPLETE"
    assert calls == ["acme"]
    assert result.runs["acme"]["status"] == "INCOMPLETE"
    assert (tmp_path / "out" / "auto.json").is_file()
    assert (tmp_path / "out" / "AUTO.md").is_file()
    assert load_overlay(tmp_path / "reg")[0].slug == "acme"


def test_a_refused_program_is_never_run(tmp_path: Path):
    path = tmp_path / "brief.json"
    path.write_text(json.dumps({"programs": [
        {"slug": "acme", "site": "acme.example",
         "policy_urls": ["https://aggregator.example.net/acme"]}]}))
    calls: list[str] = []

    def fake_run(candidate, **kwargs):  # pragma: no cover - must not be called
        calls.append(candidate.slug)
        raise AssertionError("a refused program must not be run")

    result = auto_work(path, out_dir=tmp_path / "out", registry_root=tmp_path / "reg",
                       read=reader_for(POLICY), recruit_fn=fake_run)
    assert result.status == "REFUSED"
    assert calls == []
    assert result.runs == {}
    assert "not registered" in render_auto(result)


def test_a_reviewed_record_is_not_shadowed_by_a_thinner_one(tmp_path: Path):
    package = load_registry()
    lido = next(t for t in package if t.slug == "lido")
    registration = register_program(
        Brief(slug="lido", name="Lido", site="lido.fi",
              policy_urls=("https://lido.fi/security",), repos=("lidofinance/core",)),
        registry_root=tmp_path, read=reader_for(POLICY))
    assert registration.status == "REGISTERED"
    assert any("already registered in the package registry" in r
               for r in registration.reasons)
    assert load_overlay(tmp_path) == ()  # the reviewed record is left in place
    assert load_registry(overlay=tmp_path) == package


def test_an_overlay_record_replaces_the_package_record_of_the_same_slug(tmp_path: Path):
    package = load_registry()
    total = len(package)
    lido = next(t for t in package if t.slug == "lido")
    register_program(brief(), registry_root=tmp_path, read=reader_for(POLICY))
    merged = load_registry(overlay=tmp_path)
    assert len(merged) == total + 1
    assert next(t for t in merged if t.slug == "acme").name == "Acme"
    assert next(t for t in merged if t.slug == "lido") == lido


def test_an_unreadable_overlay_record_fails_closed(tmp_path: Path):
    (tmp_path / "C").mkdir(parents=True)
    (tmp_path / "C" / "broken.json").write_text("{not json")
    from blackheart.watch.registry import RegistryError

    with pytest.raises(RegistryError, match="overlay record unreadable"):
        load_registry(overlay=tmp_path)


def _with_reader(read):
    def register(brief_, **kwargs):
        kwargs.pop("read", None)
        return register_program(brief_, read=read, **kwargs)

    return register


def test_a_brief_with_an_unknown_group_is_refused_before_it_is_written(tmp_path: Path):
    path = tmp_path / "brief.json"
    path.write_text(json.dumps({"programs": [
        {"slug": "acme", "site": "acme.example", "group": "Z",
         "policy_urls": ["https://acme.example/security"]}]}))
    with pytest.raises(ValueError, match="unknown group"):
        load_brief(path)
    with pytest.raises(ValueError, match="unknown value_class"):
        load_brief(_write(tmp_path, {"slug": "acme", "value_class": "critical",
                                     "policy_urls": ["https://acme.example/s"]}))


def _write(tmp_path: Path, record: dict) -> Path:
    path = tmp_path / "brief2.json"
    path.write_text(json.dumps({"programs": [record]}))
    return path
