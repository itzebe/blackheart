"""Acceptance bar for the Google VRP layer: routing, exclusions, fail-closed."""

from __future__ import annotations

from blackheart import vrp
from blackheart.vrp import PROGRAMS, Routing, classify


def test_a_chrome_web_store_asset_routes_to_the_extensions_program() -> None:
    r = classify("https://chromewebstore.google.com/detail/abcdef")
    assert r.kind == "extensions"
    assert r.program_id == "chrome-extensions"


def test_an_android_package_routes_to_android() -> None:
    assert classify("com.google.android.gms").program_id == "android"


def test_a_googleapis_host_routes_to_cloud() -> None:
    assert classify("https://storage.googleapis.com/my-bucket").program_id == "google-cloud"


def test_a_google_repository_routes_to_oss() -> None:
    assert classify("github.com/google/boringssl").program_id == "google-oss"


def test_a_first_party_host_routes_to_alphabet() -> None:
    assert classify("https://www.google.com/account").program_id == "alphabet"


def test_an_excluded_host_is_refused_even_though_its_domain_matches() -> None:
    r = classify("https://support.google.com/faqs")
    assert r.program_id == "alphabet"
    assert r.authorized is False
    assert r.exclusions_matched


def test_an_unknown_asset_is_not_in_scope_and_names_no_program() -> None:
    r = classify("example.com")
    assert r.program_id is None
    assert r.authorized is False
    assert "not in scope" in r.reasons[-1]


def test_an_empty_asset_is_refused() -> None:
    r = classify("   ")
    assert r.program_id is None and r.authorized is False


def test_routing_is_never_authorized_without_a_verified_policy_snapshot() -> None:
    r = classify("github.com/google/boringssl")
    assert r.authorized is False
    assert any("not verified" in reason for reason in r.reasons)


def test_a_verified_snapshot_with_a_reference_authorises_the_program() -> None:
    r = classify(
        "github.com/google/boringssl",
        policy_verified=True,
        policy_reference="program_intel:google-oss:2026-12-27",
    )
    assert r.authorized is True
    assert r.evidence_required  # the program's proof bar travels with the decision


def test_a_verified_flag_without_a_reference_is_still_refused() -> None:
    assert classify("github.com/google/boringssl", policy_verified=True).authorized is False


def test_every_program_names_an_https_policy_and_a_proof_bar() -> None:
    for p in PROGRAMS:
        assert p.policy_url.startswith("https://"), p.id
        assert p.proof, p.id
        assert p.kinds and p.assets, p.id


def test_program_ids_are_unique_and_the_programs_are_listed() -> None:
    ids = [p.id for p in PROGRAMS]
    assert len(ids) == len(set(ids))
    assert {p.id for p in vrp.programs()} == set(ids)


def test_a_routing_serialises_without_losing_its_reasons() -> None:
    r = classify("com.google.android.gms")
    payload = r.to_dict()
    assert payload["program"] == "android"
    assert payload["authorized"] is False
    assert payload["reasons"]
